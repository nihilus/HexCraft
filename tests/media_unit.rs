//! Face-detection unit tests relocated from the inline `#[cfg(test)]`
//! module in `src/media.rs`. Items used here that are not part of the
//! supported API are exposed with `#[doc(hidden)] pub` only.

use hexcraft::media::{
    FACE_CASCADE_BIN, FACE_GROUP_THRESHOLD, FaceBox, FaceDetectConfig, MAX_FACES, detect_faces,
    detect_faces_with_config, face_cascade_counts, group_face_boxes,
    group_face_boxes_with_threshold, map_face_box_inverse_rotation, parse_face_cascade,
    rotate_gray,
};

fn face_box(x: u32, y: u32, size: u32) -> FaceBox {
    FaceBox {
        x,
        y,
        width: size,
        height: size,
    }
}

#[test]
fn grouping_keeps_only_clusters_over_the_threshold() {
    // Four similar hits average (truncated, as OpenCV) into one box;
    // three similar hits and a singleton do not survive.
    let hits = vec![
        face_box(10, 10, 40),
        face_box(12, 11, 40),
        face_box(11, 12, 42),
        face_box(13, 10, 41),
        face_box(100, 100, 40),
        face_box(101, 100, 40),
        face_box(100, 101, 40),
        face_box(200, 30, 30),
    ];
    assert_eq!(group_face_boxes(hits), vec![face_box(11, 10, 40)]);
}

#[test]
fn grouping_merges_clusters_bridged_by_a_later_hit() {
    // The bridge at x=16 arrives last and is similar to a member of each
    // cluster; union-find merges both clusters into one, where assigning
    // the bridge to the first matching cluster would leave two boxes.
    let hits = vec![
        face_box(0, 0, 40),
        face_box(8, 0, 40),
        face_box(24, 0, 40),
        face_box(32, 0, 40),
        face_box(16, 0, 40),
    ];
    assert_eq!(group_face_boxes(hits), vec![face_box(16, 0, 40)]);
}

#[test]
fn grouping_suppresses_a_box_contained_in_a_larger_cluster() {
    // Six hits form the large box and four dissimilar hits form the
    // small box inside it; OpenCV's contained-box test drops the small
    // one because its container's cluster is larger.
    let mut hits = vec![face_box(30, 30, 20); 4];
    hits.extend(vec![face_box(0, 0, 100); 6]);
    assert_eq!(group_face_boxes(hits), vec![face_box(0, 0, 100)]);
}

#[test]
fn grouping_suppresses_a_contained_box_with_an_equal_cluster() {
    // OpenCV's count test alone would keep both clusters here (neither
    // outnumbers the other); the fully-contained box still goes, so no
    // returned box lies inside another.
    let mut hits = vec![face_box(30, 30, 20); 6];
    hits.extend(vec![face_box(0, 0, 100); 6]);
    assert_eq!(group_face_boxes(hits), vec![face_box(0, 0, 100)]);
}

#[test]
fn grouping_caps_at_max_faces_largest_first() {
    let mut hits = Vec::new();
    for index in 0..70u32 {
        let base = index * 100;
        for _ in 0..4 {
            hits.push(face_box(base, 0, 40));
        }
    }
    let boxes = group_face_boxes(hits);
    assert_eq!(boxes.len(), MAX_FACES);
    assert_eq!(boxes[0], face_box(0, 0, 40));
}

#[test]
fn cascade_parser_rejects_truncated_and_trailing_bytes() {
    assert!(parse_face_cascade(b"").is_none());
    assert!(parse_face_cascade(b"HXF1").is_none());
    assert!(parse_face_cascade(&FACE_CASCADE_BIN[..100]).is_none());
    let mut trailing = FACE_CASCADE_BIN.to_vec();
    trailing.push(0);
    assert!(parse_face_cascade(&trailing).is_none());
    let parsed = parse_face_cascade(FACE_CASCADE_BIN).expect("embedded cascade parses");
    assert_eq!(face_cascade_counts(), (25, 2913, 6383));
    assert_eq!(parsed.stump_count, 2913);
    assert_eq!(parsed.rect_count, 6383);
}

#[test]
fn grouping_threshold_is_parameterised() {
    // The same hits as the threshold-3 test, under other thresholds:
    // 0 keeps every cluster (including the singleton), 4 keeps none.
    let hits = || {
        vec![
            face_box(10, 10, 40),
            face_box(12, 11, 40),
            face_box(11, 12, 42),
            face_box(13, 10, 41),
            face_box(100, 100, 40),
            face_box(101, 100, 40),
            face_box(100, 101, 40),
            face_box(200, 30, 30),
        ]
    };
    assert_eq!(
        group_face_boxes_with_threshold(hits(), 0),
        vec![
            face_box(11, 10, 40),
            face_box(200, 30, 30),
            face_box(100, 100, 40)
        ]
    );
    assert!(group_face_boxes_with_threshold(hits(), 4).is_empty());
    // The wrapper is the default threshold, bit for bit.
    assert_eq!(
        group_face_boxes(hits()),
        group_face_boxes_with_threshold(hits(), FACE_GROUP_THRESHOLD)
    );
}

#[test]
fn inverse_rotation_mapping_is_exact_at_zero_and_centred_at_45() {
    // 0 degrees is the identity, even for a non-square box.
    let rect = FaceBox {
        x: 10,
        y: 20,
        width: 30,
        height: 12,
    };
    assert_eq!(
        map_face_box_inverse_rotation(rect, 200, 200, 0.0),
        Some(rect)
    );
    // A box centred on the image centre (50, 50 in a 101x101 image)
    // stays centred; at 45 degrees its corners reach half a diagonal
    // (10*sqrt(2) ~= 14.14) out, so the bounding box is 35..65.
    assert_eq!(
        map_face_box_inverse_rotation(face_box(40, 40, 20), 101, 101, 45.0),
        Some(FaceBox {
            x: 35,
            y: 35,
            width: 30,
            height: 30,
        })
    );
    // Degenerate boxes have no image.
    assert_eq!(
        map_face_box_inverse_rotation(
            FaceBox {
                x: 0,
                y: 0,
                width: 0,
                height: 10,
            },
            101,
            101,
            15.0
        ),
        None
    );
}

#[test]
fn inverse_rotation_mapping_at_180_lands_on_the_opposite_side() {
    // (60..80, 40..50) in a 101x101 image (centre 50, 50) rotates to
    // the opposite side: x 20..40, y 50..60. sin(pi) is ~1e-16, not
    // exactly 0, so allow a pixel of float slack.
    let mapped = map_face_box_inverse_rotation(
        FaceBox {
            x: 60,
            y: 40,
            width: 20,
            height: 10,
        },
        101,
        101,
        180.0,
    )
    .expect("box inside image");
    assert!((19..=21).contains(&mapped.x), "{mapped:?}");
    assert!((49..=51).contains(&mapped.y), "{mapped:?}");
    assert!((19..=22).contains(&mapped.width), "{mapped:?}");
    assert!((9..=12).contains(&mapped.height), "{mapped:?}");

    // A corner box maps into the clamped image, never outside it.
    let corner = map_face_box_inverse_rotation(face_box(0, 0, 10), 101, 101, 180.0)
        .expect("box inside image");
    assert!(corner.x + corner.width <= 101, "{corner:?}");
    assert!(corner.y + corner.height <= 101, "{corner:?}");
    assert!((89..=92).contains(&corner.x), "{corner:?}");
    assert!((89..=92).contains(&corner.y), "{corner:?}");
}

#[test]
fn rotate_gray_at_zero_is_identity_and_at_180_flips() {
    let gray: Vec<u8> = (0..25u8).collect();
    assert_eq!(rotate_gray(&gray, 5, 5, 0.0).unwrap(), gray);
    let flipped = rotate_gray(&gray, 5, 5, 180.0).unwrap();
    for (index, &pixel) in flipped.iter().enumerate() {
        let expected = gray[24 - index];
        assert!(
            pixel.abs_diff(expected) <= 1,
            "index {index}: {pixel} != {expected}"
        );
    }
    // Hostile inputs are refused, not panicked on.
    assert!(rotate_gray(&gray, 5, 5, f64::NAN).is_none());
    assert!(rotate_gray(&gray[..3], 5, 5, 15.0).is_none());
    assert!(rotate_gray(&gray, 0, 5, 15.0).is_none());
}

/// Test-local nearest-neighbour rotation (independent of `rotate_gray`):
/// image content moves by the forward rotation, samples are the nearest
/// source pixel or 0 outside. Returns the rotated buffer and the
/// forward-mapped centre point.
fn rotate_gray_nearest_for_test(
    gray: &[u8],
    width: usize,
    height: usize,
    angle_degrees: f64,
    centre: (f64, f64),
) -> (Vec<u8>, (f64, f64)) {
    let (sin, cos) = angle_degrees.to_radians().sin_cos();
    let (centre_x, centre_y) = ((width - 1) as f64 / 2.0, (height - 1) as f64 / 2.0);
    let mut rotated = vec![0u8; width * height];
    for y in 0..height {
        for x in 0..width {
            let (dx, dy) = (x as f64 - centre_x, y as f64 - centre_y);
            let (source_x, source_y) = (
                centre_x + cos * dx + sin * dy,
                centre_y - sin * dx + cos * dy,
            );
            let (nearest_x, nearest_y) = (source_x.round(), source_y.round());
            if nearest_x >= 0.0
                && nearest_y >= 0.0
                && nearest_x <= (width - 1) as f64
                && nearest_y <= (height - 1) as f64
            {
                rotated[y * width + x] = gray[nearest_y as usize * width + nearest_x as usize];
            }
        }
    }
    let (dx, dy) = (centre.0 - centre_x, centre.1 - centre_y);
    (
        rotated,
        (
            centre_x + cos * dx - sin * dy,
            centre_y + sin * dx + cos * dy,
        ),
    )
}

fn box_covers(face_box: &FaceBox, point: (u32, u32)) -> bool {
    face_box.x <= point.0
        && point.0 < face_box.x + face_box.width
        && face_box.y <= point.1
        && point.1 < face_box.y + face_box.height
}

/// End-to-end rotation tolerance on the Obama fixture: tilt the decoded
/// image by 30 degrees (nearest neighbour, test-local code), then check
/// the upright-only default scan against the multi-angle scan. At a
/// 20-degree tilt the axis-aligned cascade still finds this face, so
/// 30 degrees is where the default scan misses and the rotation pass
/// recovers it (measured on this fixture). This test was relocated from the inline module in `src/media.rs`;
/// decoding the fixture JPEG uses `decode_jpeg_rgb`.
#[test]
fn rotated_fixture_face_is_recovered_by_the_rotation_pass() {
    let path = format!(
        "{}/tests/data/faces/obama_portrait.jpg",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(path).expect("face fixture");
    let (width, height, rgb) =
        hexcraft::wine_xtension::decode_jpeg_rgb(&bytes).expect("fixture decodes");
    let mut gray: Vec<u8> = Vec::with_capacity((width * height) as usize);
    for pixel in rgb.chunks_exact(3) {
        let luma = (299 * u32::from(pixel[0])
            + 587 * u32::from(pixel[1])
            + 114 * u32::from(pixel[2])
            + 500)
            / 1000;
        gray.push(luma as u8);
    }
    let face_centre = (192.0, 103.0);
    let upright = detect_faces(&gray, width, height);
    assert!(
        upright
            .iter()
            .any(|face_box| box_covers(face_box, (192, 103))),
        "fixture sanity: upright scan finds the face: {upright:?}"
    );

    let (tilted, rotated_centre) =
        rotate_gray_nearest_for_test(&gray, width as usize, height as usize, 30.0, face_centre);
    let rotated_centre = (
        rotated_centre.0.round() as u32,
        rotated_centre.1.round() as u32,
    );
    let default_boxes = detect_faces(&tilted, width, height);
    let rotation_config = FaceDetectConfig {
        enable_rotation: true,
        ..FaceDetectConfig::default()
    };
    let rotation_boxes = detect_faces_with_config(&tilted, width, height, &rotation_config);
    eprintln!(
        "30-degree tilt, centre {rotated_centre:?}: default {default_boxes:?}; \
         rotation {rotation_boxes:?}"
    );
    assert!(
        !default_boxes
            .iter()
            .any(|face_box| box_covers(face_box, rotated_centre)),
        "default scan unexpectedly covers the tilted face at {rotated_centre:?}: \
         {default_boxes:?}; lower the tilt only if this fixture changes"
    );
    assert!(
        rotation_boxes.len() <= MAX_FACES,
        "rotation result exceeds MAX_FACES: {rotation_boxes:?}"
    );
    assert!(
        rotation_boxes
            .iter()
            .any(|face_box| box_covers(face_box, rotated_centre)),
        "rotation pass did not recover the tilted face at {rotated_centre:?}: \
         default {default_boxes:?}, rotation {rotation_boxes:?}"
    );
}

//! Tests for the bookmark lists.

use hexcraft::bookmarks::{
    Bookmark, BookmarkColor, BookmarkDiff, BookmarkRange, BookmarkSets, Bookmarks, MAX_ENTRIES,
    MAX_FIELD_BYTES, MAX_LINE_BYTES, MergePolicy,
};

#[test]
fn set_get_and_rename() {
    let mut marks = Bookmarks::new();
    assert!(marks.is_empty());
    marks.set(0x10, "header");
    assert_eq!(marks.get(0x10), Some("header"));
    marks.set(0x10, "renamed");
    assert_eq!(marks.get(0x10), Some("renamed"));
    assert_eq!(marks.len(), 1);
}

#[test]
fn remove_reports_whether_it_existed() {
    let mut marks = Bookmarks::new();
    marks.set(4, "x");
    assert!(marks.remove(4));
    assert!(!marks.remove(4));
    assert!(marks.is_empty());
}

#[test]
fn iteration_is_sorted_by_offset() {
    let mut marks = Bookmarks::new();
    marks.set(30, "c");
    marks.set(10, "a");
    marks.set(20, "b");
    let offsets: Vec<usize> = marks.iter().map(|(offset, _)| offset).collect();
    assert_eq!(offsets, vec![10, 20, 30]);
}

#[test]
fn navigation_wraps_by_direction() {
    let mut marks = Bookmarks::new();
    marks.set(10, "a");
    marks.set(20, "b");
    assert_eq!(marks.next_at_or_after(0), Some(10));
    assert_eq!(marks.next_at_or_after(10), Some(10));
    assert_eq!(marks.next_at_or_after(11), Some(20));
    assert_eq!(marks.next_at_or_after(21), None);
    assert_eq!(marks.prev_before(20), Some(10));
    assert_eq!(marks.prev_before(10), None);
}

#[test]
fn retain_within_drops_marks_past_the_end() {
    let mut marks = Bookmarks::new();
    marks.set(3, "in");
    marks.set(99, "out");
    marks.retain_within(10);
    assert_eq!(marks.len(), 1);
    assert_eq!(marks.get(3), Some("in"));
}

#[test]
fn notes_and_colors_follow_the_offset() {
    let mut marks = Bookmarks::new();
    marks.set(0x10, "header");
    assert_eq!(marks.note(0x10), Some(""));
    assert!(marks.set_note(0x10, "MZ signature"));
    assert_eq!(marks.note(0x10), Some("MZ signature"));
    assert!(!marks.set_note(0x11, "nowhere"));

    assert_eq!(marks.color(0x10), Some(BookmarkColor::Default));
    assert!(marks.set_color(0x10, BookmarkColor::Red));
    assert_eq!(marks.color(0x10), Some(BookmarkColor::Red));
    assert!(!marks.set_color(0x11, BookmarkColor::Red));

    // A rename keeps the note and the color.
    marks.set(0x10, "renamed");
    let mark = marks.bookmark(0x10).unwrap();
    assert_eq!(mark.name, "renamed");
    assert_eq!(mark.note, "MZ signature");
    assert_eq!(mark.color, BookmarkColor::Red);
    assert_eq!(mark.offset, 0x10);
}

#[test]
fn insert_replaces_the_whole_bookmark() {
    let mut marks = Bookmarks::new();
    marks.set(1, "first");
    let old = marks.insert(
        Bookmark::new(1, "second")
            .with_note("n")
            .with_color(BookmarkColor::Blue),
    );
    assert_eq!(old.unwrap().name, "first");
    assert_eq!(marks.get(1), Some("second"));
    assert_eq!(marks.note(1), Some("n"));
    assert_eq!(marks.color(1), Some(BookmarkColor::Blue));
    assert_eq!(marks.bookmarks().count(), 1);
}

#[test]
fn ranges_are_validated_and_ordered() {
    let mut marks = Bookmarks::new();
    assert!(!marks.add_range(10, 10, "empty"));
    assert!(!marks.add_range(10, 5, "inverted"));
    assert!(marks.add_range(30, 40, "late"));
    assert!(marks.add_range(10, 20, "early"));
    assert!(marks.add_range(10, 15, "nested"));

    let bounds: Vec<(usize, usize)> = marks.ranges().map(|r| (r.start, r.end)).collect();
    assert_eq!(bounds, vec![(10, 15), (10, 20), (30, 40)]);
    assert_eq!(marks.range_count(), 3);
    assert_eq!(BookmarkRange::new(5, 10, "x").unwrap().len(), 5);
    assert!(marks.remove_range(10, 20));
    assert!(!marks.remove_range(10, 20));
}

#[test]
fn ranges_contain_offsets_and_each_other() {
    let range = BookmarkRange::new(10, 20, "r").unwrap();
    assert!(range.contains(10));
    assert!(range.contains(19));
    assert!(!range.contains(20));
    assert!(!range.contains(9));
    assert!(range.overlaps(&BookmarkRange::new(19, 30, "o").unwrap()));
    assert!(!range.overlaps(&BookmarkRange::new(20, 30, "o").unwrap()));

    let mut marks = Bookmarks::new();
    marks.add_range(10, 20, "outer");
    marks.add_range(15, 25, "inner");
    let hits: Vec<&str> = marks
        .ranges_containing(16)
        .map(|range| range.label.as_str())
        .collect();
    assert_eq!(hits, vec!["outer", "inner"]);
    assert_eq!(
        marks.range_containing(16).map(|range| range.label.as_str()),
        Some("outer")
    );
    assert_eq!(marks.range_containing(30), None);
}

#[test]
fn filtering_keeps_order_and_is_case_insensitive() {
    let mut marks = Bookmarks::new();
    marks.set(30, "Needle");
    marks.set(10, "hay");
    marks.set_note(10, "a NEEDLE in the note");
    marks.set(20, "other");
    marks.set_color(20, BookmarkColor::Green);
    marks.add_range(40, 50, "needle range");
    marks.add_range(60, 70, "unrelated");

    let found = marks.filter("needle");
    let offsets: Vec<usize> = found.iter().map(|(offset, _)| offset).collect();
    assert_eq!(offsets, vec![10, 30]);
    let ranges: Vec<(usize, usize)> = found.ranges().map(|r| (r.start, r.end)).collect();
    assert_eq!(ranges, vec![(40, 50)]);

    let green = marks.filter_color(BookmarkColor::Green);
    assert_eq!(
        green.iter().map(|(offset, _)| offset).collect::<Vec<_>>(),
        vec![20]
    );

    // The filtered set is independent of the original.
    let mut found = found;
    found.remove(10);
    assert_eq!(marks.get(10), Some("hay"));
}

#[test]
fn merge_fills_gaps_and_adds_new_items() {
    let mut left = Bookmarks::new();
    left.set(10, "kept");
    left.add_range(1, 5, "left");

    let mut right = Bookmarks::new();
    right.set(10, "ignored");
    right.set_note(10, "note from right");
    right.set_color(10, BookmarkColor::Red);
    right.set(20, "new");
    right.add_range(1, 5, "right");
    right.add_range(6, 9, "extra");

    left.merge(&right);
    assert_eq!(left.get(10), Some("kept"));
    assert_eq!(left.note(10), Some("note from right"));
    assert_eq!(left.color(10), Some(BookmarkColor::Red));
    assert_eq!(left.get(20), Some("new"));
    assert_eq!(
        left.ranges().map(|r| r.label.as_str()).collect::<Vec<_>>(),
        vec!["left", "extra"]
    );

    let union = Bookmarks::new().merged(&right);
    assert_eq!(union.len(), 2);
    assert_eq!(union.range_count(), 2);
}

#[test]
fn retain_within_clamps_ranges() {
    let mut marks = Bookmarks::new();
    marks.set(3, "in");
    marks.set(10, "out");
    marks.add_range(5, 20, "clamped");
    marks.add_range(20, 30, "dropped");
    marks.retain_within(10);
    assert_eq!(marks.get(3), Some("in"));
    assert_eq!(marks.get(10), None);
    let ranges: Vec<(usize, usize)> = marks.ranges().map(|r| (r.start, r.end)).collect();
    assert_eq!(ranges, vec![(5, 10)]);
}

#[test]
fn clear_empties_marks_and_ranges() {
    let mut marks = Bookmarks::new();
    marks.set(1, "a");
    marks.add_range(2, 3, "b");
    assert!(!marks.is_empty());
    marks.clear();
    assert!(marks.is_empty());
    assert_eq!(marks.len(), 0);
    assert_eq!(marks.range_count(), 0);
}

#[test]
fn color_names_round_trip() {
    for color in BookmarkColor::ALL {
        assert_eq!(BookmarkColor::parse(color.code()), Some(color));
        assert_eq!(
            BookmarkColor::parse(&color.code().to_uppercase()),
            Some(color)
        );
        assert_eq!(color.to_string(), color.code());
        assert!(!color.label().is_empty());
    }
    assert_eq!(BookmarkColor::parse("pink"), None);
}

#[test]
fn named_sets_are_sorted_and_replaceable() {
    let mut sets = BookmarkSets::new();
    assert!(sets.is_empty());
    let mut a = Bookmarks::new();
    a.set(1, "one");
    let mut b = Bookmarks::new();
    b.set(2, "two");
    assert!(sets.insert("zeta", a.clone()).is_none());
    assert!(sets.insert("alpha", b).is_none());
    assert_eq!(sets.names().collect::<Vec<_>>(), vec!["alpha", "zeta"]);
    assert_eq!(sets.get("zeta"), Some(&a));
    assert!(sets.get_mut("zeta").is_some());
    assert_eq!(sets.iter().count(), 2);
    assert!(sets.insert("zeta", Bookmarks::new()).is_some());
    assert!(sets.remove("zeta"));
    assert!(!sets.remove("zeta"));
    assert_eq!(sets.len(), 1);
}

#[test]
fn merging_named_sets_unions_them() {
    let mut left = BookmarkSets::new();
    let mut shared = Bookmarks::new();
    shared.set(1, "one");
    left.insert("shared", shared);

    let mut right = BookmarkSets::new();
    let mut shared = Bookmarks::new();
    shared.set(1, "one");
    shared.set(2, "two");
    right.insert("shared", shared);
    let mut extra = Bookmarks::new();
    extra.set(3, "three");
    right.insert("extra", extra);

    left.merge(&right);
    assert_eq!(left.len(), 2);
    assert_eq!(left.get("shared").unwrap().len(), 2);
    assert_eq!(left.get("extra").unwrap().get(3), Some("three"));
}

#[test]
fn text_format_round_trips_every_field() {
    let mut sets = BookmarkSets::new();
    let mut first = Bookmarks::new();
    first.set(0x10, "header \"quoted\"");
    first.set_note(0x10, "line one\nline two\twith tab \\ slash\u{7}");
    first.set_color(0x10, BookmarkColor::Red);
    first.set(0x20, "ünïcode ☃");
    first.insert_range(
        BookmarkRange::new(0x30, 0x40, "range with \"label\"")
            .unwrap()
            .with_color(BookmarkColor::Blue),
    );
    sets.insert("first", first);
    let mut second = Bookmarks::new();
    second.set(0, "zero");
    sets.insert("second", second);

    let text = sets.to_text();
    let parsed = BookmarkSets::from_text(&text).unwrap();
    assert_eq!(parsed, sets);
    assert_eq!(parsed.to_text(), text);
    assert!(text.contains("color red"));
    assert!(text.contains("\\n"));
    assert!(text.contains("\\\""));
}

#[test]
fn text_parser_reads_hand_written_input() {
    let text = "\
# a comment
set \"window\"
mark 16 \"decimal offset\" color blue note \"hi\\nthere\"
range 0x20..0x2A \"ten bytes\"

set \"window\"
mark 0x30 \"added later\"
";
    let sets = BookmarkSets::from_text(text).unwrap();
    let window = sets.get("window").unwrap();
    assert_eq!(window.len(), 2);
    assert_eq!(window.get(16), Some("decimal offset"));
    assert_eq!(window.note(16), Some("hi\nthere"));
    assert_eq!(window.color(16), Some(BookmarkColor::Blue));
    assert_eq!(window.get(0x30), Some("added later"));
    let range = window.ranges().next().unwrap();
    assert_eq!((range.start, range.end), (0x20, 0x2A));
    assert_eq!(range.len(), 10);
}

#[test]
fn empty_text_round_trips() {
    let sets = BookmarkSets::new();
    assert_eq!(BookmarkSets::from_text(&sets.to_text()).unwrap(), sets);
    assert_eq!(BookmarkSets::from_text("").unwrap(), sets);
    assert_eq!(BookmarkSets::from_text("# only a comment\n").unwrap(), sets);
}

#[test]
fn text_errors_name_the_line() {
    let cases = [
        ("mark 0 \"x\"", 1, "outside"),
        ("set \"s\"\nbogus", 2, "directive"),
        ("set \"s\"\nmark nope \"x\"", 2, "offset"),
        ("set \"s\"\nmark 0 \"x\" color pink", 2, "color"),
        ("set \"s\"\nmark 0 \"unterminated", 2, "unterminated"),
        ("set \"s\"\nrange 5..5 \"empty\"", 2, "range"),
        ("set \"s\"\nrange 5 \"label\"", 2, "start..end"),
        ("set \"s\"\nmark 0 \"x\" note \"bad \\q\"", 2, "escape"),
    ];
    for (text, line, needle) in cases {
        let error = BookmarkSets::from_text(text).unwrap_err();
        assert_eq!(error.line, line, "{text:?}: {error}");
        assert!(
            error.message.to_lowercase().contains(needle),
            "{text:?}: {error}"
        );
        assert!(error.to_string().starts_with("line "));
    }
}

#[test]
fn jsonl_round_trips_marks_and_ranges() {
    let mut marks = Bookmarks::new();
    marks.insert(
        Bookmark::new(0x10, "header \"quoted\"")
            .with_note("line one\nline two\t\\ slash\u{7}")
            .with_color(BookmarkColor::Red),
    );
    marks.set(0x20, "ünïcode ☃");
    marks.insert_range(
        BookmarkRange::new(0x30, 0x40, "range")
            .unwrap()
            .with_color(BookmarkColor::Blue),
    );

    let text = marks.to_jsonl();
    let parsed = Bookmarks::from_jsonl(&text).unwrap();
    assert_eq!(parsed, marks);
    assert_eq!(parsed.to_jsonl(), text);
    assert!(text.contains("\"offset\":16"));
    assert!(text.contains("\"range\":[48,64]"));
    assert!(text.contains("\\n"));
    assert!(text.contains("\\\""));
    assert!(text.contains("\\u0007"));
}

#[test]
fn jsonl_reads_hand_written_lines_and_ignores_unknown_fields() {
    let text = "\
{\"offset\":16,\"name\":\"a\",\"extra\":true}
{\"range\":[20,30],\"name\":\"r\",\"color\":\"GREEN\"}
{\"offset\":16,\"name\":\"replaced\"}
";
    let marks = Bookmarks::from_jsonl(text).unwrap();
    assert_eq!(marks.get(16), Some("replaced"));
    assert_eq!(marks.range_count(), 1);
    let range = marks.ranges().next().unwrap();
    assert_eq!((range.start, range.end), (20, 30));
    assert_eq!(range.color, BookmarkColor::Green);
    assert_eq!(
        BookmarkColor::Default,
        BookmarkColor::parse("default").unwrap()
    );
}

#[test]
fn jsonl_errors_are_typed() {
    let cases = [
        ("{\"offset\":}", 1, "unexpected"),
        ("{\"offset\":-1}", 1, "non-negative"),
        ("{\"offset\":1.5}", 1, "non-negative"),
        ("{\"offset\":1,\"range\":[2,3]}", 1, "both"),
        ("{}", 1, "needs"),
        ("{\"range\":[5,5]}", 1, "start < end"),
        ("{\"range\":[1]}", 1, "[start, end]"),
        ("{\"range\":[1,2,3]}", 1, "[start, end]"),
        ("{\"range\":1}", 1, "array"),
        ("{\"offset\":1,\"color\":\"pink\"}", 1, "color"),
        ("{\"offset\":1,\"name\":2}", 1, "string"),
        ("{\"offset\":1} trailing", 1, "trailing"),
        ("[1,2]", 1, "object"),
        ("{\"offset\":1,\"offset\":2}", 1, "duplicate"),
        ("\n{\"offset\":1,\"color\":\"nope\"}", 2, "color"),
    ];
    for (text, line, needle) in cases {
        let error = Bookmarks::from_jsonl(text).unwrap_err();
        assert_eq!(error.line, line, "{text:?}: {error}");
        assert!(
            error.message.to_lowercase().contains(needle),
            "{text:?}: {error}"
        );
    }
}

#[test]
fn jsonl_caps_lines_fields_and_entries() {
    let long_line = format!(
        "{{\"offset\":1,\"name\":\"{}\"}}",
        "a".repeat(MAX_LINE_BYTES)
    );
    let error = Bookmarks::from_jsonl(&long_line).unwrap_err();
    assert!(error.message.contains("longer"), "{error}");

    let long_field = format!(
        "{{\"offset\":1,\"name\":\"{}\"}}",
        "a".repeat(MAX_FIELD_BYTES + 1)
    );
    let error = Bookmarks::from_jsonl(&long_field).unwrap_err();
    assert!(error.message.contains("longer"), "{error}");

    let mut many = String::new();
    for offset in 0..=MAX_ENTRIES {
        many.push_str(&format!("{{\"offset\":{offset}}}\n"));
    }
    let error = Bookmarks::from_jsonl(&many).unwrap_err();
    assert_eq!(error.line, MAX_ENTRIES + 1);
    assert!(error.message.contains("more than"), "{error}");
}

#[test]
fn csv_round_trips_and_quotes_fields() {
    let mut marks = Bookmarks::new();
    marks.insert(
        Bookmark::new(5, "a,b")
            .with_note("say \"hi\"\nnext")
            .with_color(BookmarkColor::Orange),
    );
    marks.insert_range(
        BookmarkRange::new(10, 20, "r,\"x\"")
            .unwrap()
            .with_color(BookmarkColor::Purple),
    );

    let text = marks.to_csv();
    assert!(text.starts_with("kind,offset,end,name,note,color\n"));
    let parsed = Bookmarks::from_csv(&text).unwrap();
    assert_eq!(parsed, marks);
    assert_eq!(parsed.to_csv(), text);
}

#[test]
fn csv_reads_headerless_and_reordered_headers() {
    let marks = Bookmarks::from_csv("mark,7,,seven,,red\nrange,8,9,nine,,blue\n").unwrap();
    assert_eq!(marks.get(7), Some("seven"));
    assert_eq!(marks.note(7), Some(""));
    assert_eq!(marks.color(7), Some(BookmarkColor::Red));
    assert_eq!(marks.range_count(), 1);
    assert_eq!(marks.ranges().next().unwrap().color, BookmarkColor::Blue);

    let text = "\
name,offset,kind,end,color
x,10,mark,,green
window,20,range,30,blue
";
    let marks = Bookmarks::from_csv(text).unwrap();
    assert_eq!(marks.get(10), Some("x"));
    assert_eq!(marks.color(10), Some(BookmarkColor::Green));
    let range = marks.ranges().next().unwrap();
    assert_eq!(
        (range.start, range.end, range.label.as_str()),
        (20, 30, "window")
    );
}

#[test]
fn csv_errors_are_typed() {
    let cases = [
        ("mark,nope,,x,,red", 1, "offset"),
        ("range,1,,x,,red", 1, "no end"),
        ("range,5,5,x,,red", 1, "start < end"),
        ("mark,1,2,x,,red", 1, "end"),
        ("bogus,1,,x,,red", 1, "kind"),
        ("mark,1,,x,,pink", 1, "color"),
        ("\"unterminated", 1, "unterminated"),
        ("mark", 1, "offset"),
        ("kind,offset,offset\nmark,1,2", 1, "duplicate"),
    ];
    for (text, line, needle) in cases {
        let error = Bookmarks::from_csv(text).unwrap_err();
        assert_eq!(error.line, line, "{text:?}: {error}");
        assert!(
            error.message.to_lowercase().contains(needle),
            "{text:?}: {error}"
        );
    }
}

#[test]
fn winhex_positions_round_trip() {
    let mut marks = Bookmarks::new();
    marks.insert(
        Bookmark::new(0x10, "header")
            .with_note("MZ")
            .with_color(BookmarkColor::Red),
    );
    marks.set(0x20, "");
    marks.insert_range(
        BookmarkRange::new(0x30, 0x40, "code")
            .unwrap()
            .with_color(BookmarkColor::Blue),
    );

    let text = marks.to_winhex_positions();
    assert!(text.contains("0x10\t\"header\"\t\"MZ\"\tred"));
    let parsed = Bookmarks::from_winhex_positions(&text).unwrap();
    assert_eq!(parsed, marks);
    assert_eq!(parsed.to_winhex_positions(), text);
}

#[test]
fn winhex_positions_read_plain_lines() {
    let text = "\
# positions of the last session
Offset\tDescription
0x10\theader
20\tplain name with spaces
$30\tcommented\tgreen
40h\tsuffixed
1F\thex letters
0x50\t\"quoted\"\t\"with note\"\torange
0x60..0x70\t\"block\"
";
    let marks = Bookmarks::from_winhex_positions(text).unwrap();
    assert_eq!(marks.len(), 6);
    assert_eq!(marks.get(0x10), Some("header"));
    assert_eq!(marks.get(20), Some("plain name with spaces"));
    assert_eq!(marks.get(0x30), Some("commented"));
    assert_eq!(marks.color(0x30), Some(BookmarkColor::Green));
    assert_eq!(marks.get(0x40), Some("suffixed"));
    assert_eq!(marks.get(0x1F), Some("hex letters"));
    assert_eq!(marks.note(0x50), Some("with note"));
    assert_eq!(marks.color(0x50), Some(BookmarkColor::Orange));
    let range = marks.ranges().next().unwrap();
    assert_eq!((range.start, range.end), (0x60, 0x70));
}

#[test]
fn winhex_positions_errors_are_typed() {
    let cases = [
        ("zzz\tx", 1, "position"),
        ("0x10..0x10\t\"r\"", 1, "start < end"),
        ("0x10\t\"x\"\tpink", 1, "color"),
        ("0x10\t\"x\"\t\"n\"\tred\textra", 1, "many"),
        ("0x10\t\"unterminated", 1, "unterminated"),
        ("0x10..0x20\t\"r\"\t\"n\"", 1, "note"),
        ("\n0x10\t\"x\"\t\"n\"\tred\textra", 2, "many"),
    ];
    for (text, line, needle) in cases {
        let error = Bookmarks::from_winhex_positions(text).unwrap_err();
        assert_eq!(error.line, line, "{text:?}: {error}");
        assert!(
            error.message.to_lowercase().contains(needle),
            "{text:?}: {error}"
        );
    }
}

#[test]
fn diff_reports_added_removed_and_moved_marks() {
    let mut before = Bookmarks::new();
    before.set(10, "kept");
    before.set(20, "moved");
    before.set(30, "gone");

    let mut after = Bookmarks::new();
    after.set(10, "kept");
    after.set(25, "moved");
    after.set(40, "new");

    let diff = BookmarkDiff::new(&before, &after);
    let added: Vec<usize> = diff.added_marks.iter().map(|mark| mark.offset).collect();
    let removed: Vec<usize> = diff.removed_marks.iter().map(|mark| mark.offset).collect();
    assert_eq!(added, vec![40]);
    assert_eq!(removed, vec![30]);
    assert_eq!(diff.moved_marks.len(), 1);
    assert_eq!(diff.moved_marks[0].from.offset, 20);
    assert_eq!(diff.moved_marks[0].to.offset, 25);
    assert_eq!(diff.len(), 3);
    assert!(!diff.is_empty());
}

#[test]
fn diff_reports_range_moves_and_renames() {
    let mut before = Bookmarks::new();
    before.add_range(10, 20, "moved");
    before.add_range(30, 40, "gone");
    before.set(50, "renamed");

    let mut after = Bookmarks::new();
    after.add_range(12, 22, "moved");
    after.add_range(60, 70, "new");
    after.set(50, "other name");

    let diff = BookmarkDiff::new(&before, &after);
    assert_eq!(diff.moved_ranges.len(), 1);
    assert_eq!(
        (
            diff.moved_ranges[0].from.start,
            diff.moved_ranges[0].from.end,
            diff.moved_ranges[0].to.start,
            diff.moved_ranges[0].to.end
        ),
        (10, 20, 12, 22)
    );
    assert_eq!(diff.removed_ranges.len(), 1);
    assert_eq!(diff.added_ranges.len(), 1);
    // A rename is one removal and one addition, not a move.
    assert_eq!(diff.removed_marks.len(), 1);
    assert_eq!(diff.added_marks.len(), 1);
    assert!(diff.moved_marks.is_empty());
}

#[test]
fn diff_of_equal_sets_is_empty() {
    let mut marks = Bookmarks::new();
    marks.set(1, "one");
    marks.add_range(2, 3, "two");
    let diff = BookmarkDiff::new(&marks, &marks);
    assert!(diff.is_empty());
    assert_eq!(diff.len(), 0);
    assert_eq!(diff, BookmarkDiff::default());
}

#[test]
fn next_prev_and_nearest_navigate() {
    let mut marks = Bookmarks::new();
    marks.set(10, "a");
    marks.set(20, "b");
    marks.set(30, "c");

    assert_eq!(marks.next(10), Some(20));
    assert_eq!(marks.next(9), Some(10));
    assert_eq!(marks.next(30), None);
    assert_eq!(marks.next(usize::MAX), None);
    assert_eq!(marks.prev(20), Some(10));
    assert_eq!(marks.prev(10), None);
    assert_eq!(marks.prev(0), None);
    assert_eq!(marks.prev(usize::MAX), Some(30));

    assert_eq!(marks.nearest(0), Some(10));
    assert_eq!(marks.nearest(10), Some(10));
    assert_eq!(marks.nearest(14), Some(10));
    assert_eq!(marks.nearest(16), Some(20));
    // Exactly between two marks, the later one wins.
    assert_eq!(marks.nearest(15), Some(20));
    assert_eq!(marks.nearest(25), Some(30));
    assert_eq!(marks.nearest(100), Some(30));
    assert_eq!(Bookmarks::new().nearest(5), None);
}

#[test]
fn in_range_filters_marks() {
    let mut marks = Bookmarks::new();
    for offset in [5, 10, 15, 20, 25] {
        marks.set(offset, "x");
    }

    let offsets: Vec<usize> = marks.in_range(10..20).map(|mark| mark.offset).collect();
    assert_eq!(offsets, vec![10, 15]);
    assert_eq!(marks.in_range(10..20).next_back().unwrap().offset, 15);

    let window = BookmarkRange::new(11, 25, "window").unwrap();
    let inside: Vec<usize> = marks.in_range(window).map(|mark| mark.offset).collect();
    assert_eq!(inside, vec![15, 20]);

    assert_eq!(marks.in_range(..).count(), 5);
    assert_eq!(marks.in_range(..=20).count(), 4);
    assert_eq!(marks.in_range(20..20).count(), 0);
}

#[test]
fn merge_all_renames_conflicting_sets() {
    let mut left = BookmarkSets::new();
    let mut first = Bookmarks::new();
    first.set(1, "one");
    left.insert("default", first);

    let mut right = BookmarkSets::new();
    let mut second = Bookmarks::new();
    second.set(2, "two");
    right.insert("default", second);
    let mut third = Bookmarks::new();
    third.set(3, "three");
    right.insert("default (2)", third);

    left.merge_all(&right, MergePolicy::Rename);
    assert_eq!(
        left.names().collect::<Vec<_>>(),
        vec!["default", "default (2)", "default (3)"]
    );
    assert_eq!(left.get("default").unwrap().get(1), Some("one"));
    assert_eq!(left.get("default (2)").unwrap().get(3), Some("three"));
    assert_eq!(left.get("default (3)").unwrap().get(2), Some("two"));
}

#[test]
fn merge_all_keeps_both_sets_contents() {
    let mut left = BookmarkSets::new();
    let mut first = Bookmarks::new();
    first.set(1, "one");
    left.insert("default", first);

    let mut right = BookmarkSets::new();
    let mut second = Bookmarks::new();
    second.set(1, "ignored");
    second.set_note(1, "note");
    second.set(2, "two");
    right.insert("default", second);

    let merged = left.merged_all(&right, MergePolicy::KeepBoth);
    assert_eq!(merged.len(), 1);
    let set = merged.get("default").unwrap();
    assert_eq!(set.get(1), Some("one"));
    assert_eq!(set.note(1), Some("note"));
    assert_eq!(set.get(2), Some("two"));
    // The original collection is untouched.
    assert_eq!(left.get("default").unwrap().len(), 1);

    left.merge_all(&right, MergePolicy::KeepBoth);
    assert_eq!(left.get("default").unwrap().len(), 2);
}

#[test]
fn text_format_caps_lines_and_fields() {
    let long_line = format!("set \"s\"\nmark 0 \"{}\"", "a".repeat(MAX_LINE_BYTES));
    let error = BookmarkSets::from_text(&long_line).unwrap_err();
    assert_eq!(error.line, 2);
    assert!(error.message.contains("longer"), "{error}");

    let long_field = format!("set \"s\"\nmark 0 \"{}\"", "a".repeat(MAX_FIELD_BYTES + 1));
    let error = BookmarkSets::from_text(&long_field).unwrap_err();
    assert_eq!(error.line, 2);
    assert!(error.message.contains("longer"), "{error}");
}

#[test]
fn diff_treats_metadata_changes_as_add_and_remove() {
    let mut before = Bookmarks::new();
    before.set(10, "same");
    let mut after = Bookmarks::new();
    after.insert(Bookmark::new(10, "same").with_note("new note"));
    let diff = BookmarkDiff::new(&before, &after);
    assert!(diff.moved_marks.is_empty());
    assert_eq!(diff.removed_marks.len(), 1);
    assert_eq!(diff.added_marks.len(), 1);
}

#[test]
fn csv_quoted_newlines_keep_later_line_numbers() {
    let text = "kind,offset,name\nmark,\"1\n2\",x\n";
    let error = Bookmarks::from_csv(text).unwrap_err();
    assert_eq!(error.line, 2);
    assert!(error.message.contains("offset"), "{error}");
}

#[test]
fn jsonl_handles_unicode_escapes() {
    let marks = Bookmarks::from_jsonl("{\"offset\":1,\"name\":\"\\u00e9\\uD83D\\uDE00\"}").unwrap();
    assert_eq!(marks.get(1), Some("é😀"));

    let error = Bookmarks::from_jsonl("{\"offset\":1,\"name\":\"\\uD83D\"}").unwrap_err();
    assert!(error.message.contains("surrogate"), "{error}");
    let error = Bookmarks::from_jsonl("{\"offset\":1,\"name\":\"\\q\"}").unwrap_err();
    assert!(error.message.contains("escape"), "{error}");
}

#[test]
fn empty_imports_give_empty_sets() {
    assert!(Bookmarks::from_jsonl("").unwrap().is_empty());
    assert!(Bookmarks::from_jsonl("\n \n").unwrap().is_empty());
    assert!(Bookmarks::from_csv("").unwrap().is_empty());
    assert!(
        Bookmarks::from_csv("kind,offset,end,name,note,color\n")
            .unwrap()
            .is_empty()
    );
    assert!(Bookmarks::from_winhex_positions("").unwrap().is_empty());
    assert!(
        Bookmarks::from_winhex_positions("# only\n\n")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn csv_accepts_crlf() {
    let marks = Bookmarks::from_csv("kind,offset,name\r\nmark,1,a\r\n").unwrap();
    assert_eq!(marks.get(1), Some("a"));
}

#[test]
fn text_format_reads_winhex_style_offsets() {
    let sets = BookmarkSets::from_text(
        "set \"s\"\nmark $10 \"dollar\"\nmark 20h \"suffix\"\nmark 1F \"bare hex\"\n",
    )
    .unwrap();
    let set = sets.get("s").unwrap();
    assert_eq!(set.get(0x10), Some("dollar"));
    assert_eq!(set.get(0x20), Some("suffix"));
    assert_eq!(set.get(0x1F), Some("bare hex"));
}

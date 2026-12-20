//! VSS block-list unit tests relocated from the inline `#[cfg(test)]`
//! module in `src/vss.rs`. Items used here that are not part of the
//! supported API are exposed with `#[doc(hidden)] pub` only.

use hexcraft::vss::{
    REAL_BLOCK, REAL_BLOCK_USIZE, REAL_DESCRIPTOR_SIZE, REAL_HEADER_SIZE, RECORD_DIFF_AREA,
    RealStore, VSS_IDENTIFIER, parse_real_block_list,
};

fn block_list_image(descriptors: usize) -> Vec<u8> {
    // The block list occupies the second block: `parse_real_block_list`
    // treats a first volume offset of 0 as "no chain", and in a real
    // image the list block never sits at volume offset 0.
    let base = REAL_BLOCK_USIZE;
    let mut image = vec![0u8; 2 * REAL_BLOCK_USIZE];
    image[base..base + 16].copy_from_slice(VSS_IDENTIFIER.as_slice());
    image[base + 16..base + 20].copy_from_slice(&1u32.to_le_bytes());
    image[base + 20..base + 24].copy_from_slice(&RECORD_DIFF_AREA.to_le_bytes());
    for index in 0..descriptors {
        let at = base + REAL_HEADER_SIZE + index * REAL_DESCRIPTOR_SIZE;
        image[at..at + 8].copy_from_slice(&((index as u64) * REAL_BLOCK).to_le_bytes());
        image[at + 16..at + 24]
            .copy_from_slice(&(0x8000u64 + (index as u64) * REAL_BLOCK).to_le_bytes());
    }
    image
}

#[test]
fn block_list_parse_respects_aggregate_budget() {
    let image = block_list_image(3);

    let mut store = RealStore::default();
    let mut budget = 2usize;
    parse_real_block_list(&image, 0, REAL_BLOCK, &mut store, &mut budget);
    assert_eq!(store.forward.len(), 2);
    assert_eq!(budget, 0);
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("aggregate block descriptor budget")),
        "{:?}",
        store.warnings
    );

    let mut store = RealStore::default();
    let mut budget = 100usize;
    parse_real_block_list(&image, 0, REAL_BLOCK, &mut store, &mut budget);
    assert_eq!(store.forward.len(), 3);
    assert_eq!(budget, 97);
}

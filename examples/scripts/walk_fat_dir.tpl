// walk_fat_dir.tpl - list the short (8.3) entries of a FAT directory.
//
// Apply at the first directory entry (a directory dump, or `goto` to the
// root directory first). Each entry is 32 bytes: 0x00 ends the directory,
// 0xE5 marks a deleted entry and attribute 0x0F a long-name slot; those are
// skipped by moving to the next entry. The status byte is read first and
// rewound with `move -1`, so the following fields keep the on-disk layout.
template "Walk FAT directory"
applies_to file
begin
    set entries = 0
    {
        uint8 "status"
        if status == 0 { exitLoop }
        if status == 0xE5 {
            move 31
        } else {
            move -1
            char[8] "base_name"
            char[3] "extension"
            uint8 "attributes"
            if attributes == 0x0F {
                move 20
            } else {
                move 14
                uint16 "first_cluster"
                uint32 "size"
                output concat("entry ", base_name, ".", extension, " size ", size) "entry"
            }
        }
        set entries = entries + 1
        if entries >= 512 { exitLoop }
    } [unlimited]
    output entries "entries"
end

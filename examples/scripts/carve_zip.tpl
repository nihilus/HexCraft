// carve_zip.tpl - list the local file headers of a ZIP archive.
//
// Apply to a ZIP file (or any blob that may contain one). `find` moves the
// cursor to the next "PK\x03\x04" signature, the fixed 30-byte local header
// is read, then the entry name and the extra field, so the next search
// starts at the entry data. The loop ends when no signature is left or
// after 64 entries.
template "Carve ZIP local headers"
applies_to file
read-only
begin
    set entries = 0
    while 1 {
        find 0x504B0304
        if _found == 0 { break }
        section "ZIP entry"
            hex 4 "signature"
            uint16 "version_needed"
            uint16 "flags"
            uint16 "method"
            uint16 "mod_time"
            uint16 "mod_date"
            uint32 "crc32"
            uint32 "compressed_size"
            uint32 "uncompressed_size"
            uint16 "name_length"
            uint16 "extra_length"
            char[name_length] "entry_name"
            move extra_length
        endsection
        output concat("ZIP ", entry_name, " method=", method, " size=", uncompressed_size) "entry"
        set entries = entries + 1
        if entries >= 64 { break }
    }
    output entries "entries"
end

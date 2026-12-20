// patch_header.tpl - overwrite the flags byte of a toy 8-byte header.
//
// Layout: magic[4] "HDR1", version (u8), flags (u8), reserved (u16 LE).
// `write` records an edit instead of touching the input; the edit is only
// applied when the outcome is replayed through the Document API
// (ScriptOutcome::apply or WinHexTemplate::run_script). Reads after the
// write see the modified working copy.
template "Patch flags byte"
applies_to file
requires 0 "48 44 52 31"
begin
    section "Header"
        char[4] "magic"
        uint8 "version"
        uint8 "flags"
        uint16 "reserved"
    endsection
    output concat("version ", version, " flags ", hex(flags)) "before"
    gotoex 5
    write 0x80
    gotoex 5
    byte "flags_after"
    output concat("flags now ", hex(flags_after)) "after"
    message "patched offset 5"
end

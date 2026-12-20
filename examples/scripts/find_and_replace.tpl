// find_and_replace.tpl - replace up to 16 copies of a 4-byte marker.
//
// `find` moves the cursor to the next match and records it in _found;
// `replace ... [1]` rewrites one match and leaves the cursor after it.
// The loop stops on a miss, on a failed replace or after the cap. Edits are
// recorded, not applied: replay them with ScriptOutcome::apply or
// WinHexTemplate::run_script.
template "Find and replace"
applies_to file
begin
    set hits = 0
    while hits < 16 {
        find 0xDEADBEEF
        if _found == 0 { break }
        replace 0xDEADBEEF 0xCAFEBABE [1]
        if _replaced == 0 { break }
        set hits = hits + 1
    }
    message "replaced " hits " marker(s)"
    output hits "replaced"
end

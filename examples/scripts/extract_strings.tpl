// extract_strings.tpl - print printable ASCII runs of at least four bytes.
//
// Walks the document one byte at a time with a hidden `char` read, keeps a
// run buffer and flushes it on every non-printable byte. The walk stops at
// the end of the data or after 1 MiB, whichever comes first.
template "Extract printable strings"
applies_to file
read-only
begin
    set run = ""
    set scanned = 0
    {
        hidden char "c"
        set scanned = scanned + 1
        if c >= 0x20 && c < 0x7F {
            set run = concat(run, c)
        } else {
            if length(run) >= 4 {
                output run "string"
            }
            set run = ""
        }
        if scanned >= 1048576 { exitLoop }
    } [unlimited]
    if length(run) >= 4 {
        output run "string"
    }
    output scanned "bytes scanned"
end

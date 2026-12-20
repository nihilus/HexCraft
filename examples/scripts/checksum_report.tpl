// checksum_report.tpl - checksum a length-prefixed payload.
//
// Header: uint32 payload_length (LE) followed by that many bytes. The
// block selects exactly the payload, so every checksum covers it and
// `copy`/`delete` would act on the same range. Each checksum appends its
// labelled digest to the script output and leaves the digest in _checksum.
template "Checksum report"
applies_to file
begin
    uint32 "payload_length"
    block 4 (4 + payload_length)
    message "payload " blocklength() " bytes at " blockstart()
    checksum crc32
    checksum md5
    checksum sha256
    output _checksum "last digest"
end

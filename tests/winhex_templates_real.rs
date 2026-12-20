//! Real WinHex `.tpl` templates from
//! [kacos2000/WinHex_Templates](https://github.com/kacos2000/WinHex_Templates),
//! embedded as raw string constants (line endings normalised to LF) and
//! evaluated against synthetic buffers.
//!
//! The sources were fetched at authoring time with `gh`; nothing here touches
//! the network. Every expected value is derived from the buffer layout, not
//! from the interpreter's output.

use hexcraft::winhex_template::{AppliesTo, EvaluatedField, Evaluation, WinHexTemplate};

fn field<'a>(evaluation: &'a Evaluation, name: &str) -> &'a EvaluatedField {
    evaluation
        .fields
        .iter()
        .find(|field| field.name == name)
        .unwrap_or_else(|| {
            panic!(
                "field {name:?} missing; got {:?}",
                evaluation
                    .fields
                    .iter()
                    .map(|field| &field.name)
                    .collect::<Vec<_>>()
            )
        })
}

fn fields_named<'a>(evaluation: &'a Evaluation, name: &str) -> Vec<&'a EvaluatedField> {
    evaluation
        .fields
        .iter()
        .filter(|field| field.name == name)
        .collect()
}

fn put_u16_le(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32_le(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64_le(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_u16_be(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put_u32_be(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

// ---------------------------------------------------------------------------
// Embedded real templates
// ---------------------------------------------------------------------------

/// `WinHex_additional/BMP.tpl`
const BMP_TPL: &str = r#"template "BMP File Format (with Palette)"

// Template by Khomenko Volodymyr, Ukraine.

description "Structure of a BMP image file"
appliesto file

requires 0x00	"42 4D" 	// 'BM'

begin
	section	"BMP File Header"
		read-only char[2]	"BMP_ID"		// 00
		uint32	"File size"				// 02
		uint32	"Reserved"				// 06
		uint32  "ImageDataOffset"			// 0A
	endsection

	section	"BMP Info Header"
		uint32	"HeaderSize"				// 0E
		uint32	"Width"					// 12
		uint32	"Height"				// 16
		uint16	"Planes"				// 1A
		uint16	"BPP"					// 1C
		uint32	"CompessionMethod"			// 1E
		uint32	"ImageSize"				// 22
		uint32	"XPixelsPerMeter"			// 26
		uint32	"YPixelsPerMeter"			// 2A
		uint32	"PaletteSize"				// 2E
		uint32	"ColorsImportant"			// 32
	endsection

	section	"Palette(If PaletteSize=0 then no palette)"
		numbering 0

		{
			byte "B[~]"
			byte "G[~]"
			byte "R[~]"
			byte "A[~]"

		} [PaletteSize]
	endsection
end
"#;

/// `MBR.tpl`
const MBR_TPL: &str = r#"template "MBR Partition Table"

// Based on Template by Stefan Fleischmann
// X-Ways Software Technology AG
//
// modified by
//
// Costas Katsavounidis - 2021 v.1
// kacos2000 [at] gmail.com
// https://github.com/kacos2000

// To be applied to sector 0 of a physical hard disk

description "MBR Partition Table"
applies_to disk
sector-aligned
requires 510 "55 AA"
read-only

begin
	goto 440 
    section "MBR - Disk Signature"
	    hex 4 "Disk Signature (hex)"
	    move -4
	    hexadecimal uint32 "Same reversed (hex)" // as seen in Windows Registry
    endSection
	move 2

    // MBR Partitions list
	numbering 1
	{
	    section	"MBR - Partition Entry #~"
	        hex 1     "Boot Indicator (0x80=Bootable)" //If TRUE (0x80), the partition is active and can be booted
	        uint8     "Start head"
	        uint_flex "5,4,3,2,1,0" "Start sector"
	        move -4
	        uint_flex "7,6,15,14,13,12,11,10,9,8" "Start cylinder"
	        move -2
	        hex 1	  "Partition type indicator (hex)"
            ifEqual   "Partition type indicator (hex)" 0xEE
                move -1
                hex 1 " => Protective MBR (GPT part. follows)" //Protective MBR area exists on a GPT partition layout for backward compatibility
                else
                // ref: https://docs.microsoft.com/en-us/windows/win32/fileio/basic-and-dynamic-disks
                
                ifEqual "Partition type indicator (hex)" 0x00
                    move -1
                    hex 1 " => Unused Partition"
                else
                ifEqual "Partition type indicator (hex)" 0x05
                    move -1
                    hex 1 " => Extended Partition"
                else
                ifEqual "Partition type indicator (hex)" 0x01
                    move -1
                    hex 1 " => FAT12 partition"
                else
                ifEqual "Partition type indicator (hex)" 0x04
                    move -1
                    hex 1 " => FAT16 partition"
                else
                ifEqual "Partition type indicator (hex)" 0x0B
                    move -1
                    hex 1 " => FAT32 partition"
                else
                ifEqual "Partition type indicator (hex)" 0x07
                    move -1
                    hex 1 " => IFS partition"
                else
                ifEqual "Partition type indicator (hex)" 0x42
                    move -1
                    hex 1 " => logical disk manager (LDM) partition"
                else  
                ifEqual "Partition type indicator (hex)" 0x80
                    move -1
                    hex 1 " => NTFT partition"
                else  
                ifEqual "Partition type indicator (hex)" 0xC0
                    move -1
                    hex 1 " => NTFT mirror or striped array"
                else
                // upto here ref: https://docs.microsoft.com/en-us/windows/win32/fileio/disk-partition-types
                // and
                // https://docs.microsoft.com/en-us/windows/win32/api/vds/ns-vds-create_partition_parameters
                
                ifEqual "Partition type indicator (hex)" 0x0E
                    move -1
                    hex 1 " => FAT (LBA-mapped*) - (FAT16)" //Extended-INT13 equivalent of 0x06 (FAT16 formated from Win10)
                else
                ifEqual "Partition type indicator (hex)" 0x06
                    move -1
                    hex 1 " => UDF partition" //UDF formated from Win10 
                else
                ifEqual "Partition type indicator (hex)" 0x0C
                    move -1
                    hex 1 " => FAT32 (LBA-mapped*) " //FAT32 formated from Win10 - Extended-INT13 equivalent of 0x0B
                else
                ifEqual "Partition type indicator (hex)" 0x0F
                    move -1
                    hex 1 " => Extended partition (LBA-mapped*)" //Extended-INT13 equivalent of 0x05
                else
                    move -1
                    hex 1 " => https://www.win.tue.nl/~aeb/partitions/partition_types-1.html <=" 
                    //*Full list: https://www.win.tue.nl/~aeb/partitions/partition_types-1.html
            EndIf
            uint8     "End head"
	        uint_flex "5,4,3,2,1,0" "End sector"
	        move -4
	        uint_flex "7,6,15,14,13,12,11,10,9,8" "End cylinder"
	        move -2
	        uint32	"Sectors preceding partition ~"
	        uint32	"Sectors in partition ~"
       endsection
	} [4]

	hex 2 "MBR Boot Signature" //describes whether the intent of a given sector is for it to be a Boot Sector (=AA55h) or not
    // End of Master Boot Record (MBR)
end"#;

/// `WinHex_additional/SQLite Header.tpl`
const SQLITE_HEADER_TPL: &str = r#"template "SQLite Header"

// Template by Terrance Maguire
// terrance.maguire@gmail.com
// Version 1.5 - 20180320

// Every SQLite file starts with the header record.
// The Database Header is 100 Bytes in Length
// This template follows Database Header Format from www.SQLite.org
// Select the File Mode in XWF

description "SQLite - Header Record"
fixed_start 0
requires 0 "53514C69746520666F726D6174203300"
big-endian
read-only
begin
   hex 16	        "SQLite Format 3 Header"			//00
	uint16				"Page Size in Bytes"		                    //16
	uint8				"Write Version (1 Journal 2 WAL >2 RO)"	//18
	uint8				"Read Version (1 Journal 2 WAL)"	//19
	move 4
	uint32				"File Change Counter (not used by WAL)" //24
	uint32           "Size of Database File in Pages"        //28
	uint32				"First Freelist Trunk Page"        //32
	uint32              "Total Freelist Pages"            //36
	move 4
	uint32             "Schema Format Number"   //44
	move 4
	uint32				"Auto vacuum largest b-tree page"	//52
	uint32              "Database Text Encoding"              //56
	move 4
	uint32              "Incremental vacuum mode (zero=no)" //64
	uint32              "Application ID"                        //68
	move 20
   uint32              "Version-Valid-for-Number"            //92
	uint32              "SQLite Version Number"               //96
end"#;

/// `WinHex_additional/WAVPCM.tpl`
const WAVPCM_TPL: &str = r#"template "WAV PCM File Format"

// Template by Khomenko Volodymyr, Ukraine.

description "Structure of a simple WAV-PCM (unpacked) audio file"
appliesto file

requires 0x00	"52 49 46 46" 	// 'RIFF'
requires 0x08	"57 41 56 45" 	// 'WAVE'
requires 0x0C	"66 6d 74 20" 	// 'fmt '

begin
	section	"RIFF block"
		read-only char[4]	"RIFF_ID"		// 00
		uint32	"Data size(filesize-8)"			// 04
		read-only char[4]	"RIFF_FORMAT"		// 08
	endsection

	section	"FMT block"
		read-only char[4]	"FMT_ID"		// 0C
		uint32	"FMT_SIZE"				// 10
		uint16	"wFormatTag"				// 14
		uint16	"nChannels"				// 16
		uint32	"nSamplesPerSec"			// 18
		uint32	"nAvrgBytesPerSec"			// 1C
		uint16	"nBlockAlign"				// 20
		uint16	"wBitsPerSample"			// 22

		// Skip bytes till begin of next block (in case of FMT_SIZE>16)
		move FMT_SIZE
		move -16
	endsection

	section	"DATA block"	
		read-only char[4]	"DATA_ID"
		uint32	"DATA_SIZE"
	endsection
end
"#;

/// `NTFS_VBR.tpl`
const NTFS_VBR_TPL: &str = r#"template "NTFS VBR"

// Costas Katsavounidis - 2021 v.1b
// kacos2000 [at] gmail.com
// https://github.com/kacos2000

// To be applied to sector 0 of an NTFS Volume
// Template also reads the last sector of the Volume (Backup Boot Record)

description "NTFS - Volume Boot Record Structure"
//applies_to file
sector-aligned
read-only  

//requires 0x03  "4E 54 46 53 20 20 20 20" // ID must be "NTFS", including trailing spaces
//requires 0x03  "2D 46 56 45 2D 46 53 2D" // ID can be "-FVE-FS-"
requires 0x1FE "55 AA"                   //Valid boot sector signature

begin
	section	"NTFS Boot Sector & BPB Structure"
        hex 2	"JMP instruction"	
        move 1  //0x90 in assembly = "no op"; short for no operation    
        // https://thestarman.pcministry.com/asm/mbr/NTFSBR.htm
		char[8]	"System Name"
	    uint16	"Bytes_per_sector"
	    uint8	"Sectors_per_cluster"
	    uint16	"Reserved sectors"
        move 5  // skip 3* always zero bytes & 2* unused by NTFS bytes
	    hex 1	"Media descriptor (hex)" //Range: F0, F8, F9, FA, FB, FC, FD, FE, and FF
	    move 2  // skip unused by NTFS bytes
	    uint16	"Sectors per track"
	    uint16	"Nr of Heads"	
	    uint32	"Nr of Hidden sectors"
	    move 4  // skip 4 unused by NTFS bytes
	    hex 1	"Drive Select (INT 13h drive Nr)"   // (usuallly 0x80 => First HDD)
                                                    // 0x80:1st hard disk 
                                                    // 0x81	2nd hard disk 
                                                    // 0x82:3rd hard disk 
                                                    // ..
                                                    // 0xFF:128th hard disk
        // https://thestarman.pcministry.com/asm/mbr/NTFSBR.htm                                        
        move 3  // skip (usually 0x00800)
	    int64	"Total_sectors_excl_backup_boot_sector"
	    int64	"LCN of $MFT"	
	    int64	"LCN of $MFTMirr"	
	    int8	"Clusters Per File Record Segment"
       move 3
		 uint8   "Clusters Per Index Buffer"
	    move 3  // skip unused by NTFS bytes
	    hex 4	"32-bit serial number (hex)"
	    move -4
	    hexadecimal uint32 "32-bit SN (hex, reversed)"
	    move -4
	    hex 8	"64-bit serial number (hex)"
	    uint32	"Checksum" 
	    goto 0x1FE			
	    hex 2 "Boot Signature" //describes whether the intent of a given sector is for it to be a Boot Sector (=AA55h) or not
    endSection
    
    //Read the backup boot sector 

    ifGreater ((Bytes_per_sector)*(Total_sectors_excl_backup_boot_sector)) 0
        goto ((Bytes_per_sector)*(Total_sectors_excl_backup_boot_sector))
        section	"[Backup] NTFS Boot Sector & BPB Structure"
            hex 2	"JMP instruction"
            move 1  //0x90 in assembly = "no op"; short for no operation    
            // https://thestarman.pcministry.com/asm/mbr/NTFSBR.htm			
	        char[8]	"File System Name"
	        uint16	"Bytes_per_sector"
	        uint8	"Sectors_per_cluster"
	        uint16	"Reserved sectors"
            move 5  // skip 3* always zero bytes & 2* unused by NTFS bytes
	        hex 1	"Media descriptor (hex)" //Range: F0, F8, F9, FA, FB, FC, FD, FE, and FF
	        move 2  // skip 2 unused by NTFS bytes
	        uint16	"Sectors per track"
	        uint16	"Nr of Heads"	
	        uint32	"Nr of Hidden sectors"
	        move 4  // skip 4 unused by NTFS bytes
	        hex 1	"Drive Select (INT 13h drive Nr)" 
            move 3  // skip (usually 0x00800)
	        int64	"Total sectors (excl. backup boot sector)"
	        int64	"LCN_of_$MFT"	
	        int64	"LCN_of_$MFTMirr"	
	        int8	"Clusters Per File Record Segment"
           move 3
			  uint8   "Clusters Per Index Buffer"
	        move 3  // skip unused by NTFS bytes
	        hex 4	"32-bit serial number (hex)"
	        move -4
	        hexadecimal uint32 "32-bit SN (hex, reversed)"
	        move -4
	        hex 8	"64-bit serial number (hex)"
	        uint32	"Checksum" 
	        move 426			
	        hex 2 "Boot Signature" //describes whether the intent of a given sector is for it to be a Boot Sector (=AA55h) or not
        endSection
    endIf
end"#;

// ---------------------------------------------------------------------------
// BMP.tpl
// ---------------------------------------------------------------------------

/// A 54-byte BMP header followed by a three-entry BGRA palette.
fn bmp_data() -> Vec<u8> {
    let mut data = vec![0u8; 54 + 3 * 4];
    let file_size = data.len() as u32;
    data[0..2].copy_from_slice(b"BM");
    put_u32_le(&mut data, 2, file_size);
    put_u32_le(&mut data, 6, 0);
    put_u32_le(&mut data, 10, 54); // pixel data starts after the palette
    put_u32_le(&mut data, 14, 40); // BITMAPINFOHEADER
    put_u32_le(&mut data, 18, 7); // width
    put_u32_le(&mut data, 22, 5); // height
    put_u16_le(&mut data, 26, 1); // planes
    put_u16_le(&mut data, 28, 8); // bits per pixel
    put_u32_le(&mut data, 30, 0); // BI_RGB
    put_u32_le(&mut data, 34, 36); // image size
    put_u32_le(&mut data, 38, 2835);
    put_u32_le(&mut data, 42, 2835);
    put_u32_le(&mut data, 46, 3); // palette entries
    put_u32_le(&mut data, 50, 2); // important colours
    data[54..58].copy_from_slice(&[0x10, 0x20, 0x30, 0x00]);
    data[58..62].copy_from_slice(&[0x40, 0x50, 0x60, 0x80]);
    data[62..66].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF]);
    data
}

#[test]
fn real_bmp_template_reads_header_and_palette() {
    let template = WinHexTemplate::parse(BMP_TPL).expect("BMP.tpl parses");
    assert_eq!(template.name, "BMP File Format (with Palette)");
    assert_eq!(
        template.description.as_deref(),
        Some("Structure of a BMP image file")
    );
    assert_eq!(template.applies_to, Some(AppliesTo::File));
    assert_eq!(template.requires.len(), 1);
    assert_eq!(template.requires[0].offset, 0);
    assert_eq!(template.requires[0].bytes, b"BM");

    let data = bmp_data();
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);

    let id = field(&evaluation, "BMP_ID");
    assert_eq!(id.offset, 0);
    assert_eq!(id.type_name, "char");
    assert_eq!(id.value, "BM");
    assert_eq!(id.section, "BMP File Header");

    assert_eq!(field(&evaluation, "File size").offset, 2);
    assert_eq!(field(&evaluation, "File size").value, "66");
    assert_eq!(field(&evaluation, "ImageDataOffset").offset, 10);
    assert_eq!(field(&evaluation, "ImageDataOffset").value, "54");

    assert_eq!(field(&evaluation, "HeaderSize").offset, 14);
    assert_eq!(field(&evaluation, "HeaderSize").value, "40");
    assert_eq!(field(&evaluation, "Width").offset, 18);
    assert_eq!(field(&evaluation, "Width").value, "7");
    assert_eq!(field(&evaluation, "Height").offset, 22);
    assert_eq!(field(&evaluation, "Height").value, "5");
    assert_eq!(field(&evaluation, "Planes").offset, 26);
    assert_eq!(field(&evaluation, "Planes").value, "1");
    assert_eq!(field(&evaluation, "BPP").offset, 28);
    assert_eq!(field(&evaluation, "BPP").value, "8");
    assert_eq!(field(&evaluation, "PaletteSize").offset, 46);
    assert_eq!(field(&evaluation, "PaletteSize").value, "3");
    assert_eq!(field(&evaluation, "ColorsImportant").offset, 50);
    assert_eq!(field(&evaluation, "ColorsImportant").value, "2");

    // The palette loop repeats PaletteSize times, naming entries with "~".
    let b0 = field(&evaluation, "B[0]");
    assert_eq!(b0.offset, 54);
    assert_eq!(b0.value, "16");
    assert_eq!(b0.section, "Palette(If PaletteSize=0 then no palette)");
    assert_eq!(field(&evaluation, "G[1]").offset, 59);
    assert_eq!(field(&evaluation, "G[1]").value, "80");
    assert_eq!(field(&evaluation, "R[2]").offset, 64);
    assert_eq!(field(&evaluation, "R[2]").value, "204");
    assert_eq!(field(&evaluation, "A[2]").offset, 65);
    assert_eq!(field(&evaluation, "A[2]").value, "255");
    assert_eq!(fields_named(&evaluation, "B[0]").len(), 1);
    assert_eq!(fields_named(&evaluation, "B[2]").len(), 1);
}

// ---------------------------------------------------------------------------
// MBR.tpl
// ---------------------------------------------------------------------------

struct MbrEntry {
    boot: u8,
    head: u8,
    sector: u8,
    cylinder: u16,
    kind: u8,
    end_head: u8,
    end_sector: u8,
    end_cylinder: u16,
    lba: u32,
    sectors: u32,
}

fn mbr_sector(entries: &[MbrEntry; 4]) -> Vec<u8> {
    let mut data = vec![0u8; 512];
    data[440..444].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    for (index, entry) in entries.iter().enumerate() {
        let start = 446 + index * 16;
        data[start] = entry.boot;
        data[start + 1] = entry.head;
        // CHS packs the sector's high cylinder bits in the top two bits.
        data[start + 2] = entry.sector | (((entry.cylinder >> 2) & 0xC0) as u8);
        data[start + 3] = (entry.cylinder & 0xFF) as u8;
        data[start + 4] = entry.kind;
        data[start + 5] = entry.end_head;
        data[start + 6] = entry.end_sector | (((entry.end_cylinder >> 2) & 0xC0) as u8);
        data[start + 7] = (entry.end_cylinder & 0xFF) as u8;
        put_u32_le(&mut data, start + 8, entry.lba);
        put_u32_le(&mut data, start + 12, entry.sectors);
    }
    data[510] = 0x55;
    data[511] = 0xAA;
    data
}

fn sample_mbr_entries() -> [MbrEntry; 4] {
    [
        MbrEntry {
            boot: 0x80,
            head: 0x02,
            sector: 33,
            cylinder: 0x123,
            kind: 0x07,
            end_head: 0x0A,
            end_sector: 17,
            end_cylinder: 0x45,
            lba: 2048,
            sectors: 4096,
        },
        MbrEntry {
            boot: 0,
            head: 0,
            sector: 1,
            cylinder: 0,
            kind: 0xEE,
            end_head: 0,
            end_sector: 1,
            end_cylinder: 0,
            lba: 1,
            sectors: 1,
        },
        MbrEntry {
            boot: 0,
            head: 0,
            sector: 1,
            cylinder: 0,
            kind: 0x83,
            end_head: 0,
            end_sector: 1,
            end_cylinder: 0,
            lba: 100,
            sectors: 200,
        },
        MbrEntry {
            boot: 0,
            head: 0,
            sector: 0,
            cylinder: 0,
            kind: 0x00,
            end_head: 0,
            end_sector: 0,
            end_cylinder: 0,
            lba: 0,
            sectors: 0,
        },
    ]
}

#[test]
fn real_mbr_template_decodes_signature_chs_and_partition_chain() {
    let template = WinHexTemplate::parse(MBR_TPL).expect("MBR.tpl parses");
    assert_eq!(template.name, "MBR Partition Table");
    assert_eq!(template.applies_to, Some(AppliesTo::Disk));
    assert!(template.sector_aligned);
    assert!(template.read_only);
    assert_eq!(template.requires.len(), 1);
    assert_eq!(template.requires[0].offset, 510);
    assert_eq!(template.requires[0].bytes, [0x55, 0xAA]);

    let evaluation = template.evaluate(&mbr_sector(&sample_mbr_entries()));
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);

    assert_eq!(field(&evaluation, "Disk Signature (hex)").offset, 440);
    assert_eq!(
        field(&evaluation, "Disk Signature (hex)").value,
        "11 22 33 44"
    );
    assert_eq!(field(&evaluation, "Same reversed (hex)").offset, 440);
    assert_eq!(
        field(&evaluation, "Same reversed (hex)").value,
        "0x44332211"
    );

    // First entry: boot flag and CHS decoded through uint_flex.
    assert_eq!(
        field(&evaluation, "Boot Indicator (0x80=Bootable)").offset,
        446
    );
    assert_eq!(
        field(&evaluation, "Boot Indicator (0x80=Bootable)").value,
        "80"
    );
    assert_eq!(field(&evaluation, "Start head").offset, 447);
    assert_eq!(field(&evaluation, "Start head").value, "2");
    assert_eq!(field(&evaluation, "Start sector").offset, 448);
    assert_eq!(field(&evaluation, "Start sector").value, "33");
    assert_eq!(field(&evaluation, "Start cylinder").offset, 448);
    assert_eq!(field(&evaluation, "Start cylinder").value, "291");
    assert_eq!(field(&evaluation, "End cylinder").value, "69");

    // The ifEqual chain selects exactly one descriptive branch per entry:
    // 0x07 -> IFS, 0xEE -> protective, 0x83 -> fallback, 0x00 -> unused.
    assert_eq!(fields_named(&evaluation, " => IFS partition").len(), 1);
    assert_eq!(
        fields_named(&evaluation, " => Protective MBR (GPT part. follows)").len(),
        1
    );
    assert_eq!(fields_named(&evaluation, " => Unused Partition").len(), 1);
    // The interpreter expands every "~" to the record number, including the
    // one in the URL, so the fallback branch of entry 3 is named ".../3aeb/...".
    assert_eq!(
        fields_named(
            &evaluation,
            " => https://www.win.tue.nl/3aeb/partitions/partition_types-1.html <="
        )
        .len(),
        1
    );
    assert_eq!(
        fields_named(&evaluation, " => IFS partition")[0].offset,
        450
    );

    assert_eq!(
        field(&evaluation, "Sectors preceding partition 1").offset,
        454
    );
    assert_eq!(
        field(&evaluation, "Sectors preceding partition 1").value,
        "2048"
    );
    assert_eq!(field(&evaluation, "Sectors in partition 1").offset, 458);
    assert_eq!(field(&evaluation, "Sectors in partition 1").value, "4096");
    assert_eq!(
        field(&evaluation, "Sectors preceding partition 4").value,
        "0"
    );
    assert_eq!(
        field(&evaluation, "Sectors in partition 4").section,
        "MBR - Partition Entry #4"
    );

    assert_eq!(field(&evaluation, "MBR Boot Signature").offset, 510);
    assert_eq!(field(&evaluation, "MBR Boot Signature").value, "55 AA");

    // A sector without the 0x55AA signature is rejected by `requires`.
    let mut broken = mbr_sector(&sample_mbr_entries());
    broken[510] = 0;
    let evaluation = template.evaluate(&broken);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);
    assert!(
        evaluation.errors[0].contains("0x1FE"),
        "{:?}",
        evaluation.errors
    );
}

// ---------------------------------------------------------------------------
// SQLite Header.tpl
// ---------------------------------------------------------------------------

fn sqlite_header() -> [u8; 100] {
    let mut data = [0u8; 100];
    data[0..16].copy_from_slice(b"SQLite format 3\0");
    put_u16_be(&mut data, 16, 4096);
    data[18] = 1; // write version: journal
    data[19] = 2; // read version: WAL
    put_u32_be(&mut data, 20, 0xDEAD_BEEF); // skipped by "move 4"
    put_u32_be(&mut data, 24, 43);
    put_u32_be(&mut data, 28, 7);
    put_u32_be(&mut data, 32, 5);
    put_u32_be(&mut data, 36, 9);
    put_u32_be(&mut data, 40, 0xCAFE_BABE); // skipped
    put_u32_be(&mut data, 44, 4);
    put_u32_be(&mut data, 48, 0x0102_0304); // skipped
    put_u32_be(&mut data, 52, 11);
    put_u32_be(&mut data, 56, 1); // UTF-8
    put_u32_be(&mut data, 60, 0x0506_0708); // skipped
    put_u32_be(&mut data, 64, 0);
    put_u32_be(&mut data, 68, 0x1234_5678);
    data[72..92].fill(0xAA); // skipped by "move 20"
    put_u32_be(&mut data, 92, 123_456);
    put_u32_be(&mut data, 96, 3_045_001);
    data
}

#[test]
fn real_sqlite_header_template_reads_the_big_endian_header() {
    let template = WinHexTemplate::parse(SQLITE_HEADER_TPL).expect("SQLite Header.tpl parses");
    assert_eq!(template.name, "SQLite Header");
    assert_eq!(
        template.description.as_deref(),
        Some("SQLite - Header Record")
    );
    assert_eq!(template.fixed_start, Some(0));
    assert!(template.big_endian);
    assert!(template.read_only);
    assert_eq!(template.requires.len(), 1);
    assert_eq!(template.requires[0].offset, 0);
    assert_eq!(template.requires[0].bytes.len(), 16);

    let evaluation = template.evaluate(&sqlite_header());
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);

    assert_eq!(
        field(&evaluation, "SQLite Format 3 Header").value,
        "53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00"
    );
    // Big-endian 4096 is 0x1000; little-endian would read 16.
    assert_eq!(field(&evaluation, "Page Size in Bytes").offset, 16);
    assert_eq!(field(&evaluation, "Page Size in Bytes").value, "4096");
    assert_eq!(
        field(&evaluation, "Write Version (1 Journal 2 WAL >2 RO)").offset,
        18
    );
    assert_eq!(
        field(&evaluation, "Write Version (1 Journal 2 WAL >2 RO)").value,
        "1"
    );
    assert_eq!(
        field(&evaluation, "Read Version (1 Journal 2 WAL)").value,
        "2"
    );
    assert_eq!(
        field(&evaluation, "File Change Counter (not used by WAL)").offset,
        24
    );
    assert_eq!(
        field(&evaluation, "File Change Counter (not used by WAL)").value,
        "43"
    );
    assert_eq!(
        field(&evaluation, "Size of Database File in Pages").value,
        "7"
    );
    assert_eq!(field(&evaluation, "First Freelist Trunk Page").offset, 32);
    assert_eq!(field(&evaluation, "First Freelist Trunk Page").value, "5");
    assert_eq!(field(&evaluation, "Total Freelist Pages").offset, 36);
    assert_eq!(field(&evaluation, "Total Freelist Pages").value, "9");
    assert_eq!(field(&evaluation, "Schema Format Number").offset, 44);
    assert_eq!(field(&evaluation, "Schema Format Number").value, "4");
    assert_eq!(
        field(&evaluation, "Auto vacuum largest b-tree page").offset,
        52
    );
    assert_eq!(
        field(&evaluation, "Auto vacuum largest b-tree page").value,
        "11"
    );
    assert_eq!(field(&evaluation, "Database Text Encoding").offset, 56);
    assert_eq!(field(&evaluation, "Database Text Encoding").value, "1");
    assert_eq!(
        field(&evaluation, "Incremental vacuum mode (zero=no)").offset,
        64
    );
    assert_eq!(
        field(&evaluation, "Incremental vacuum mode (zero=no)").value,
        "0"
    );
    assert_eq!(field(&evaluation, "Application ID").offset, 68);
    assert_eq!(
        field(&evaluation, "Application ID").value,
        0x1234_5678u32.to_string()
    );
    assert_eq!(field(&evaluation, "Version-Valid-for-Number").offset, 92);
    assert_eq!(
        field(&evaluation, "Version-Valid-for-Number").value,
        "123456"
    );
    assert_eq!(field(&evaluation, "SQLite Version Number").offset, 96);
    assert_eq!(field(&evaluation, "SQLite Version Number").value, "3045001");
}

// ---------------------------------------------------------------------------
// WAVPCM.tpl
// ---------------------------------------------------------------------------

fn wav_data() -> Vec<u8> {
    // RIFF header + 18-byte fmt chunk (16 fields + 2 pad bytes) + data chunk.
    let mut data = vec![0u8; 46];
    data[0..4].copy_from_slice(b"RIFF");
    put_u32_le(&mut data, 4, 38); // file size - 8
    data[8..12].copy_from_slice(b"WAVE");
    data[12..16].copy_from_slice(b"fmt ");
    put_u32_le(&mut data, 16, 18); // fmt chunk size
    put_u16_le(&mut data, 20, 1); // PCM
    put_u16_le(&mut data, 22, 2); // channels
    put_u32_le(&mut data, 24, 44_100);
    put_u32_le(&mut data, 28, 176_400);
    put_u16_le(&mut data, 32, 4); // block align
    put_u16_le(&mut data, 34, 16); // bits per sample
    data[38..42].copy_from_slice(b"data");
    put_u32_le(&mut data, 42, 4);
    data
}

#[test]
fn real_wavpcm_template_reads_riff_fmt_and_data_blocks() {
    let template = WinHexTemplate::parse(WAVPCM_TPL).expect("WAVPCM.tpl parses");
    assert_eq!(template.name, "WAV PCM File Format");
    assert_eq!(template.applies_to, Some(AppliesTo::File));
    assert_eq!(template.requires.len(), 3);
    assert_eq!(template.requires[0].offset, 0);
    assert_eq!(template.requires[0].bytes, b"RIFF");
    assert_eq!(template.requires[1].offset, 8);
    assert_eq!(template.requires[1].bytes, b"WAVE");
    assert_eq!(template.requires[2].offset, 12);
    assert_eq!(template.requires[2].bytes, b"fmt ");

    let data = wav_data();
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);

    assert_eq!(field(&evaluation, "RIFF_ID").offset, 0);
    assert_eq!(field(&evaluation, "RIFF_ID").value, "RIFF");
    assert_eq!(field(&evaluation, "Data size(filesize-8)").offset, 4);
    assert_eq!(field(&evaluation, "Data size(filesize-8)").value, "38");
    assert_eq!(field(&evaluation, "RIFF_FORMAT").offset, 8);
    assert_eq!(field(&evaluation, "RIFF_FORMAT").value, "WAVE");
    assert_eq!(field(&evaluation, "FMT_ID").offset, 12);
    assert_eq!(field(&evaluation, "FMT_SIZE").offset, 16);
    assert_eq!(field(&evaluation, "FMT_SIZE").value, "18");
    assert_eq!(field(&evaluation, "wFormatTag").offset, 20);
    assert_eq!(field(&evaluation, "wFormatTag").value, "1");
    assert_eq!(field(&evaluation, "nChannels").offset, 22);
    assert_eq!(field(&evaluation, "nChannels").value, "2");
    assert_eq!(field(&evaluation, "nSamplesPerSec").offset, 24);
    assert_eq!(field(&evaluation, "nSamplesPerSec").value, "44100");
    assert_eq!(field(&evaluation, "nAvrgBytesPerSec").offset, 28);
    assert_eq!(field(&evaluation, "nAvrgBytesPerSec").value, "176400");
    assert_eq!(field(&evaluation, "nBlockAlign").offset, 32);
    assert_eq!(field(&evaluation, "wBitsPerSample").offset, 34);
    assert_eq!(field(&evaluation, "wBitsPerSample").value, "16");
    // move FMT_SIZE (18) then move -16 lands on 38, i.e. after the extra 2 bytes.
    assert_eq!(field(&evaluation, "DATA_ID").offset, 38);
    assert_eq!(field(&evaluation, "DATA_ID").value, "data");
    assert_eq!(field(&evaluation, "DATA_SIZE").offset, 42);
    assert_eq!(field(&evaluation, "DATA_SIZE").value, "4");

    // The third `requires` check is the one that rejects a non-fmt chunk.
    let mut broken = data.clone();
    broken[12..16].copy_from_slice(b"LIST");
    let evaluation = template.evaluate(&broken);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);
    assert!(
        evaluation.errors[0].contains("0xC"),
        "{:?}",
        evaluation.errors
    );
}

// ---------------------------------------------------------------------------
// NTFS_VBR.tpl
// ---------------------------------------------------------------------------

/// Fill one NTFS boot sector at `base`: the primary one and its backup.
fn ntfs_boot_sector(data: &mut [u8], base: usize) {
    data[base] = 0xEB;
    data[base + 1] = 0x52;
    data[base + 2] = 0x90;
    data[base + 3..base + 11].copy_from_slice(b"NTFS    ");
    put_u16_le(data, base + 11, 512); // bytes per sector
    data[base + 13] = 8; // sectors per cluster
    put_u16_le(data, base + 14, 0); // reserved sectors
    data[base + 21] = 0xF8; // media descriptor
    put_u16_le(data, base + 24, 63); // sectors per track
    put_u16_le(data, base + 26, 255); // heads
    put_u32_le(data, base + 28, 63); // hidden sectors
    data[base + 36] = 0x80; // drive select
    put_u64_le(data, base + 40, 1); // total sectors excluding the backup
    put_u64_le(data, base + 48, 4); // LCN of $MFT
    put_u64_le(data, base + 56, 2); // LCN of $MFTMirr
    data[base + 64] = 0xF6; // clusters per file record segment: -10
    data[base + 68] = 1; // clusters per index buffer
    data[base + 72..base + 80].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    put_u32_le(data, base + 80, 0xAABB_CCDD); // checksum
    data[base + 510] = 0x55;
    data[base + 511] = 0xAA;
}

#[test]
fn real_ntfs_vbr_template_reads_primary_and_backup_boot_sectors() {
    let template = WinHexTemplate::parse(NTFS_VBR_TPL).expect("NTFS_VBR.tpl parses");
    assert_eq!(template.name, "NTFS VBR");
    assert_eq!(
        template.description.as_deref(),
        Some("NTFS - Volume Boot Record Structure")
    );
    assert_eq!(template.applies_to, None);
    assert!(template.sector_aligned);
    assert!(template.read_only);
    assert_eq!(template.requires.len(), 1);
    assert_eq!(template.requires[0].offset, 0x1FE);
    assert_eq!(template.requires[0].bytes, [0x55, 0xAA]);

    // 512-byte primary sector plus the backup boot sector at 512.
    let mut data = vec![0u8; 1024];
    ntfs_boot_sector(&mut data, 0);
    ntfs_boot_sector(&mut data, 512);

    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);

    assert_eq!(field(&evaluation, "System Name").offset, 3);
    assert_eq!(field(&evaluation, "System Name").value, "NTFS    ");
    assert_eq!(field(&evaluation, "Bytes_per_sector").offset, 11);
    assert_eq!(field(&evaluation, "Bytes_per_sector").value, "512");
    assert_eq!(field(&evaluation, "Sectors_per_cluster").offset, 13);
    assert_eq!(field(&evaluation, "Sectors_per_cluster").value, "8");
    assert_eq!(field(&evaluation, "Media descriptor (hex)").offset, 21);
    assert_eq!(field(&evaluation, "Media descriptor (hex)").value, "F8");
    assert_eq!(field(&evaluation, "Nr of Hidden sectors").offset, 28);
    assert_eq!(field(&evaluation, "Nr of Hidden sectors").value, "63");
    assert_eq!(
        field(&evaluation, "Total_sectors_excl_backup_boot_sector").offset,
        40
    );
    assert_eq!(
        field(&evaluation, "Total_sectors_excl_backup_boot_sector").value,
        "1"
    );
    assert_eq!(field(&evaluation, "LCN of $MFT").offset, 48);
    assert_eq!(field(&evaluation, "LCN of $MFT").value, "4");
    assert_eq!(field(&evaluation, "LCN of $MFTMirr").offset, 56);
    assert_eq!(field(&evaluation, "LCN of $MFTMirr").value, "2");
    assert_eq!(
        field(&evaluation, "Clusters Per File Record Segment").value,
        "-10"
    );
    assert_eq!(
        field(&evaluation, "32-bit serial number (hex)").value,
        "11 22 33 44"
    );
    assert_eq!(field(&evaluation, "32-bit SN (hex, reversed)").offset, 72);
    assert_eq!(
        field(&evaluation, "32-bit SN (hex, reversed)").value,
        "0x44332211"
    );
    assert_eq!(
        field(&evaluation, "64-bit serial number (hex)").value,
        "11 22 33 44 55 66 77 88"
    );
    assert_eq!(field(&evaluation, "Checksum").offset, 80);
    assert_eq!(
        field(&evaluation, "Checksum").value,
        0xAABB_CCDDu32.to_string()
    );

    // The same layout is read again from the backup sector.
    let byte_sectors = fields_named(&evaluation, "Bytes_per_sector");
    assert_eq!(byte_sectors.len(), 2);
    assert_eq!(byte_sectors[1].offset, 523);
    assert_eq!(byte_sectors[1].value, "512");
    assert_eq!(field(&evaluation, "File System Name").offset, 515);
    assert_eq!(field(&evaluation, "File System Name").value, "NTFS    ");
    assert_eq!(
        field(&evaluation, "File System Name").section,
        "[Backup] NTFS Boot Sector & BPB Structure"
    );

    let signatures = fields_named(&evaluation, "Boot Signature");
    assert_eq!(signatures.len(), 2);
    assert_eq!(signatures[0].offset, 510);
    assert_eq!(signatures[0].value, "55 AA");
    assert_eq!(signatures[1].offset, 1022);
    assert_eq!(signatures[1].value, "55 AA");

    // With zero total sectors the ifGreater guard skips the backup sector.
    put_u64_le(&mut data, 40, 0);
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert!(fields_named(&evaluation, "File System Name").is_empty());
    assert_eq!(fields_named(&evaluation, "Boot Signature").len(), 1);
}

// ---------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------

/// Deterministic SplitMix64, so a failing case is reproducible without a
/// dependency.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

fn random_buffers(template: &WinHexTemplate, rng: &mut Rng) -> Vec<Vec<u8>> {
    let mut buffers = Vec::new();
    for len in [16usize, 4096] {
        let plain: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        buffers.push(plain.clone());
        // The same random bytes with the `requires` checks satisfied, so the
        // body also runs on hostile values.
        let mut matching = plain;
        for requirement in &template.requires {
            let end = requirement.offset + requirement.bytes.len();
            if end > matching.len() {
                matching.resize(end, 0);
            }
            matching[requirement.offset..end].copy_from_slice(&requirement.bytes);
        }
        buffers.push(matching);
    }
    buffers
}

#[test]
fn real_templates_survive_empty_and_random_buffers() {
    let templates = [
        ("BMP.tpl", BMP_TPL),
        ("MBR.tpl", MBR_TPL),
        ("SQLite Header.tpl", SQLITE_HEADER_TPL),
        ("WAVPCM.tpl", WAVPCM_TPL),
        ("NTFS_VBR.tpl", NTFS_VBR_TPL),
    ];
    let mut rng = Rng(0x5EED_1234_ABCD_0001);
    for (name, source) in templates {
        let template =
            WinHexTemplate::parse(source).unwrap_or_else(|error| panic!("{name}: {error}"));

        // An empty buffer cannot satisfy any of these templates' `requires`.
        let evaluation = template.evaluate(&[]);
        assert!(evaluation.fields.is_empty(), "{name}");
        assert_eq!(
            evaluation.errors.len(),
            1,
            "{name}: {:?}",
            evaluation.errors
        );
        assert!(
            evaluation.errors[0].contains("requires"),
            "{name}: {:?}",
            evaluation.errors
        );

        // Evaluating random bytes must not panic, and no field may point
        // outside the buffer.
        for data in random_buffers(&template, &mut rng) {
            let evaluation = template.evaluate(&data);
            for field in &evaluation.fields {
                assert!(
                    field.offset <= data.len(),
                    "{name}: field {} at {} in {} bytes",
                    field.name,
                    field.offset,
                    data.len()
                );
            }
        }
    }
}

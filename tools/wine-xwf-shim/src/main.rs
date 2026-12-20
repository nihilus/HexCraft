//! Run a native Windows X-Tension DLL under Wine, driven by HexCraft.
//!
//! `argv[1]` is the plugin DLL. The helper speaks `hexcraft-xwf-shim/1`
//! (README.md) over stdin/stdout: it performs the handshake, loads the DLL,
//! resolves the `XT_*` callbacks, and exports the `XWF_*` host functions the
//! plugin imports, forwarding every call to the host and returning its
//! answer.

mod abi;
mod base64;
mod json;
mod protocol;
mod xwf;

#[cfg(windows)]
mod clr;
#[cfg(windows)]
mod plugin;
#[cfg(windows)]
mod seh;
#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() {
    std::process::exit(run());
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "wine-xwf-shim is a Windows helper: build it for x86_64-pc-windows-gnu and run it under Wine."
    );
}

#[cfg(windows)]
fn run() -> i32 {
    use crate::json::Json;

    let Some(plugin_path) = std::env::args().nth(1) else {
        eprintln!("usage: wine-xwf-shim.exe PLUGIN.dll");
        return 64;
    };

    // Keep every exported shim reachable so the linker cannot discard
    // it: the plugin resolves XWF_* by name from this executable's
    // export table. This list mirrors exports.def (build.rs roots the
    // exports there too, and an undefined export name fails the link).
    let exports: [usize; 91] = [
        xwf::XWF_GetItemSize as *const () as usize,
        xwf::XWF_Read as *const () as usize,
        xwf::XWF_Write as *const () as usize,
        xwf::XWF_GetItemName as *const () as usize,
        xwf::XWF_OpenItem as *const () as usize,
        xwf::XWF_Close as *const () as usize,
        xwf::XWF_GetSelectedItems as *const () as usize,
        xwf::XWF_OutputMessage as *const () as usize,
        xwf::XWF_ReportCell as *const () as usize,
        xwf::XWF_Label as *const () as usize,
        xwf::XWF_AddToReportTable as *const () as usize,
        xwf::XWF_GetLabels as *const () as usize,
        xwf::XWF_GetReportTableAssocs as *const () as usize,
        xwf::XWF_GetProp as *const () as usize,
        xwf::XWF_GetItemInformation as *const () as usize,
        xwf::XWF_SetItemInformation as *const () as usize,
        xwf::XWF_ShouldStop as *const () as usize,
        xwf::XWF_ShowProgress as *const () as usize,
        xwf::XWF_SetProgressPercentage as *const () as usize,
        xwf::XWF_SetProgressDescription as *const () as usize,
        xwf::XWF_HideProgress as *const () as usize,
        xwf::XWF_GetUserInput as *const () as usize,
        xwf::XWF_AddComment as *const () as usize,
        xwf::XWF_AddEvent as *const () as usize,
        xwf::XWF_AddExtractedMetadata as *const () as usize,
        xwf::XWF_AddSearchTerm as *const () as usize,
        xwf::XWF_CloseContainer as *const () as usize,
        xwf::XWF_CloseEvObj as *const () as usize,
        xwf::XWF_CopyToContainer as *const () as usize,
        xwf::XWF_CreateContainer as *const () as usize,
        xwf::XWF_CreateEvObj as *const () as usize,
        xwf::XWF_CreateFile as *const () as usize,
        xwf::XWF_CreateItem as *const () as usize,
        xwf::XWF_DeleteEvObj as *const () as usize,
        xwf::XWF_FindItem as *const () as usize,
        xwf::XWF_FindItem1 as *const () as usize,
        xwf::XWF_GetBlock as *const () as usize,
        xwf::XWF_GetCaseProp as *const () as usize,
        xwf::XWF_GetCellText as *const () as usize,
        xwf::XWF_GetColumnTitle as *const () as usize,
        xwf::XWF_GetComment as *const () as usize,
        xwf::XWF_GetDriveInfo as *const () as usize,
        xwf::XWF_GetEvent as *const () as usize,
        xwf::XWF_GetEvObj as *const () as usize,
        xwf::XWF_GetEvObjProp as *const () as usize,
        xwf::XWF_GetEvObjReportTableAssocs as *const () as usize,
        xwf::XWF_GetExtractedMetadata as *const () as usize,
        xwf::XWF_GetFileCount as *const () as usize,
        xwf::XWF_GetFirstEvObj as *const () as usize,
        xwf::XWF_GetHashSetAssocs as *const () as usize,
        xwf::XWF_GetHashValue as *const () as usize,
        xwf::XWF_GetItemCount as *const () as usize,
        xwf::XWF_GetItemIDForSector as *const () as usize,
        xwf::XWF_GetItemOfs as *const () as usize,
        xwf::XWF_GetItemParent as *const () as usize,
        xwf::XWF_GetItemType as *const () as usize,
        xwf::XWF_GetMetadata as *const () as usize,
        xwf::XWF_GetMetadataEx as *const () as usize,
        xwf::XWF_GetNextEvObj as *const () as usize,
        xwf::XWF_GetRasterImage as *const () as usize,
        xwf::XWF_GetReportTableInfo as *const () as usize,
        xwf::XWF_GetSectorContents as *const () as usize,
        xwf::XWF_GetSize as *const () as usize,
        xwf::XWF_GetText as *const () as usize,
        xwf::XWF_GetVSProp as *const () as usize,
        xwf::XWF_GetVolumeInformation as *const () as usize,
        xwf::XWF_GetVolumeName as *const () as usize,
        xwf::XWF_GetWindow as *const () as usize,
        xwf::XWF_ManageSearchTerm as *const () as usize,
        xwf::XWF_Mount as *const () as usize,
        xwf::XWF_PrepareTextAccess as *const () as usize,
        xwf::XWF_ReleaseMem as *const () as usize,
        xwf::XWF_Search as *const () as usize,
        xwf::XWF_SectorIO as *const () as usize,
        xwf::XWF_SelectVolumeSnapshot as *const () as usize,
        xwf::XWF_SetBlock as *const () as usize,
        xwf::XWF_SetHashValue as *const () as usize,
        xwf::XWF_SetItemDataRuns as *const () as usize,
        xwf::XWF_SetItemName as *const () as usize,
        xwf::XWF_SetItemOfs as *const () as usize,
        xwf::XWF_SetItemParent as *const () as usize,
        xwf::XWF_SetItemSize as *const () as usize,
        xwf::XWF_SetItemType as *const () as usize,
        xwf::XWF_Unmount as *const () as usize,
        xwf::XWF_OpenEvObj as *const () as usize,
        xwf::XWF_AddSearchHit as *const () as usize,
        xwf::XWF_GetSearchHit as *const () as usize,
        xwf::XWF_GetSearchTerm as *const () as usize,
        xwf::XWF_SetSearchHit as *const () as usize,
        xwf::XWF_GetItemTimeStamps as *const () as usize,
        xwf::XWF_SetItemTimeStamps as *const () as usize,
    ];
    std::hint::black_box(&exports);

    // The XWF_* shims stay reachable through the export table alone:
    // build.rs passes exports.def to the PE linker, whose named exports
    // root every listed symbol (an export with no definition fails the
    // link), so no anchor list is needed here.
    if let Err(error) = protocol::connect() {
        eprintln!("wine-xwf-shim: {error}");
        return 70;
    }
    // Duplicate the inherited stdin/stdout handles for the protocol before
    // touching CRT fd 2: under Wine, `_dup2` on stderr closes the std
    // handle whose slot number is also Unix fd 2's mapping, so a later
    // duplicate of stdout can land on the parent's stderr file.
    protocol::normalize_stderr();

    let plugin_name = std::path::Path::new(&plugin_path)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or(&plugin_path);
    let hello = match protocol::request(
        "hello",
        Json::object([
            ("protocol", Json::string(protocol::PROTOCOL_VERSION)),
            ("plugin", Json::string(plugin_name)),
            ("pid", Json::Int(i64::from(std::process::id()))),
            (
                "message_limit",
                Json::Int(protocol::MAX_MESSAGE_BYTES as i64),
            ),
        ]),
    ) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("wine-xwf-shim: handshake failed: {error}");
            return 70;
        }
    };
    let host_protocol = hello
        .get("protocol")
        .and_then(Json::as_str)
        .unwrap_or_default();
    if host_protocol != protocol::PROTOCOL_VERSION {
        eprintln!(
            "wine-xwf-shim: protocol mismatch: the host speaks {host_protocol:?}, this shim speaks {:?}",
            protocol::PROTOCOL_VERSION
        );
        return 70;
    }
    let xt_init = hello.get("xt_init");
    let xt_version = xt_init
        .and_then(|value| value.get("version"))
        .and_then(Json::as_u64)
        .unwrap_or(0) as u32;
    // XT_INIT_XWF is the default: run as X-Ways Forensics would.
    let xt_flags = xt_init
        .and_then(|value| value.get("flags"))
        .and_then(Json::as_u64)
        .unwrap_or(1) as u32;
    // XT_ACTION_DBC (directory browser context menu) is the default:
    // this host applies the plugin to selected evidence items.
    let op_type = xt_init
        .and_then(|value| value.get("op_type"))
        .and_then(Json::as_u64)
        .unwrap_or(0) as u32;
    // The host's single evidence object and its volume handle, passed
    // to XT_Prepare/XT_Finalize as hEvidence/hVolume (0 when the host
    // does not declare them).
    let evidence_handle = hello
        .get("evidence_handle")
        .and_then(Json::as_u64)
        .unwrap_or(0) as usize as crate::abi::Handle;
    let volume_handle = hello
        .get("volume_handle")
        .and_then(Json::as_u64)
        .unwrap_or(0) as usize as crate::abi::Handle;

    // Managed plugins run on the default domain Mono creates here,
    // whose ApplicationName is empty (see clr.rs); fix it before the
    // load so a ctor reading it sees the host executable's name.
    let mut managed_hosted = false;
    if clr::is_managed_plugin(&plugin_path) {
        // A managed plugin only ever runs through the bootstrap
        // wrapper: calling its entries directly would let a managed
        // exception escape at Mono's native-to-managed boundary and
        // abort this process. Hosting failure therefore refuses the
        // run here, before the plugin is loaded.
        match clr::fix_application_name(&plugin_path) {
            Ok(()) => managed_hosted = true,
            Err(error) => {
                return abort(&format!(
                    "managed plugin hosting unavailable/failed: {error}"
                ));
            }
        }
    }
    let plugin = match plugin::Plugin::load(&plugin_path) {
        Ok(plugin) => plugin,
        Err(error) => return abort(&error),
    };
    let exports = plugin.exports();
    let loaded = Json::object([(
        "exports",
        Json::Array(exports.iter().map(|name| Json::string(*name)).collect()),
    )]);
    if let Err(error) = protocol::request("loaded", loaded) {
        eprintln!("wine-xwf-shim: {error}");
        return 70;
    }

    // XT_Init's hMainWnd and LicenseInfo: this host has no main window
    // of its own, so pass the desktop window (also reported inside the
    // LicenseInfo below, at the offset the SDK struct puts hMainWnd).
    //
    // LicenseInfo layout presented to the plugin. Two SDK lineages read
    // the same offsets, and this buffer satisfies both:
    //   - Vendor SDK header (SourceForge xwf-api HEAD c46a1bd,
    //     src/X-Tension.h:481): { DWORD nVersion; DWORD nFlags;
    //     HANDLE hMainWnd; struct LicenseInfo* pLicInfo; } — 24 bytes
    //     on x64 at default packing (the 21.5 dongle/BYOD delivery).
    //   - Jedson's XwaysKPF_x64 (disassembled): requires the DWORD at
    //     +0 to equal 36 (its header copy's struct size; otherwise it
    //     logs "Invalid 'LicenseInfo' size: %u") and bit 0 of the DWORD
    //     at +4 set (otherwise "License is Invalid: 0x%08x"); it then
    //     copies 36 bytes and continues degraded in both failure cases.
    // Field by field:
    //   +0  u32 = 36: KPF's size word; the HEAD lineage's nVersion
    //       slot. No tested HEAD-lineage plugin reads nVersion as a
    //       license version (TruffleHog defines the struct and ignores
    //       the pointer; HashExporter and the C# bindings ignore the
    //       fourth argument entirely), so the size reading wins.
    //   +4  u32 = 1: flags bit 0 — KPF's licensed flag and the HEAD
    //       lineage's nFlags in one. This host presents a compatible
    //       licensed-X-Ways-Forensics license context for plugin
    //       gating; HexCraft is not X-Ways software and no vendor
    //       license is held. No tested layout has serial-number or
    //       licensee-string fields, and none are invented here.
    //   +8  ptr = the desktop window, identical to XT_Init's hMainWnd
    //       argument below (HEAD lineage's hMainWnd slot).
    //   +16 ptr = NULL: pLicInfo is a next-pointer chain in the HEAD
    //       lineage; NULL terminates the single-entry chain (a self
    //       pointer would loop a chain walker). KPF ran its lifecycle
    //       against a zeroed buffer before this change, so NULL here
    //       is empirically safe for it.
    //   +24..48 zero padding: the allocation stays 48 bytes so a
    //       plugin whose struct copy is larger than 36 never reads
    //       past the buffer; KPF copies only its 36 bytes.
    let main_wnd = win::desktop_window();
    let mut license_info = [0u8; 48];
    license_info[..4].copy_from_slice(&36u32.to_le_bytes());
    license_info[4..8].copy_from_slice(&1u32.to_le_bytes());
    let wnd_bytes = (main_wnd as usize).to_le_bytes();
    license_info[8..8 + wnd_bytes.len()].copy_from_slice(&wnd_bytes);
    let (init_value, init_thrown) = match call_entry(
        managed_hosted,
        plugin.init as *const () as usize,
        "XT_Init",
        xt_version as usize,
        xt_flags as usize,
        main_wnd as usize,
        license_info.as_mut_ptr() as usize,
    ) {
        Ok(result) => result,
        Err(error) => return abort(&error),
    };
    let init_result = if init_thrown {
        eprintln!("wine-xwf-shim: XT_Init threw a foreign exception; refusing the plugin");
        -1
    } else {
        init_value as i32
    };
    // XT_Init returns -1 to refuse loading; 0x01/0x02 are the ready flags
    // (thread-unsafe/thread-safe) and other bits are informational.
    if init_result < 0 {
        return abort(&format!("XT_Init returned {init_result}"));
    }

    // XT_Prepare negative returns decline the run, they are not failures:
    // -1/-3 also suppress XT_Finalize, -2 excludes this volume only, -4
    // stops the whole operation. Non-negative flag combinations proceed;
    // the item loop below runs regardless of CALLPI, because this host
    // only ever serves the queued selected items.
    let mut prepared = true;
    let mut call_finalize = true;
    if let Some(prepare) = plugin.prepare {
        let (value, thrown) = match call_entry(
            managed_hosted,
            prepare as *const () as usize,
            "XT_Prepare",
            volume_handle as usize,
            evidence_handle as usize,
            op_type as usize,
            0,
        ) {
            Ok(result) => result,
            Err(error) => return abort(&error),
        };
        let result = if thrown {
            eprintln!("wine-xwf-shim: XT_Prepare threw a foreign exception; declining the run");
            -1
        } else {
            value as i32
        };
        if result < 0 {
            prepared = false;
            call_finalize = !matches!(result, -1 | -3);
        }
    }

    let mut processed: u64 = 0;
    let mut stopped = false;
    // Prepare-only plugins (no XT_ProcessItem[Ex]) did their work in
    // XT_Prepare; there is no per-item callback to drive.
    if prepared && !(plugin.process_item.is_none() && plugin.process_item_ex.is_none()) {
        loop {
            let reply = match protocol::request("next_item", Json::object([])) {
                Ok(reply) => reply,
                Err(error) => {
                    eprintln!("wine-xwf-shim: {error}");
                    return 70;
                }
            };
            let Some(item) = reply.get("item").filter(|item| !matches!(item, Json::Null)) else {
                break;
            };
            let item_id = item.get("id").and_then(Json::as_i64).unwrap_or(-1) as i32;
            let result = match process_one(&plugin, item_id, managed_hosted) {
                Ok(result) => result,
                Err(error) => return abort(&error),
            };
            processed += 1;
            if result != 0 || protocol::stop_requested() {
                stopped = true;
                break;
            }
        }
    }

    // XT_Finalize returns 0 or informational flags (refresh listing,
    // save snapshot); neither is a failure.
    if call_finalize {
        if let Some(finalize) = plugin.finalize {
            let (_value, thrown) = match call_entry(
                managed_hosted,
                finalize as *const () as usize,
                "XT_Finalize",
                volume_handle as usize,
                evidence_handle as usize,
                op_type as usize,
                0,
            ) {
                Ok(result) => result,
                Err(error) => return abort(&error),
            };
            if thrown {
                eprintln!("wine-xwf-shim: XT_Finalize threw a foreign exception; continuing");
            }
        }
    }
    // XT_Done is the vendor host's unload hook (called once, after the
    // run). Native plugins go through the SEH trampoline here, before
    // `done` is sent so any XWF_* calls it makes are still served.
    // Managed plugins are skipped deliberately: the CLR bootstrap does
    // not register a Done delegate, and a direct vtfixup call would
    // bypass its exception containment (documented limitation).
    if !managed_hosted {
        if let Some(done_fn) = plugin.done {
            let (_value, thrown) = seh::call_plugin4(done_fn as *const () as usize, 0, 0, 0, 0);
            if thrown {
                eprintln!("wine-xwf-shim: XT_Done threw a foreign exception; continuing");
            }
        }
    }
    let done = Json::object([
        ("items", Json::Int(processed as i64)),
        ("stopped", Json::Bool(stopped)),
        ("failed_calls", Json::Int(protocol::failure_count() as i64)),
    ]);
    if let Err(error) = protocol::request("done", done) {
        eprintln!("wine-xwf-shim: {error}");
        return 70;
    }
    // Unload only after `done`: a plugin whose worker threads are still
    // winding down must not have its code unmapped mid-flight.
    // Residual race, accepted: a detached plugin thread can still
    // touch the unmapped image in the milliseconds before this
    // process exits; there is no join handle to wait on (the plugin
    // owns its threads), and the vendor host faces the same window
    // when it unloads the DLL after a run.
    drop(plugin);
    clr::remove_bootstrap();
    0
}

/// Call one plugin entry. A managed-hosted plugin only ever goes
/// through the bootstrap wrapper, which catches managed exceptions
/// the SEH trampoline cannot contain (and which would otherwise
/// abort the process at Mono's native-to-managed boundary); a
/// hosting failure there is an `Err` and the caller refuses the run
/// — there is deliberately no direct-call fallback for managed
/// plugins. Native plugins go through the trampoline directly.
///
/// Residual risk, documented: managed entries bypass the SEH
/// trampoline, so a native fault (access violation) inside plugin
/// code invoked through a managed delegate has no landing pad and
/// takes the shim process down with it. The wrapper catches managed
/// exceptions only; containing native faults on this path would
/// need the entry invoked from native code under the trampoline,
/// which is exactly the boundary managed exceptions escape through.
#[cfg(windows)]
fn call_entry(
    managed_hosted: bool,
    fallback: usize,
    entry: &str,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
) -> Result<(i64, bool), String> {
    if managed_hosted {
        return clr::call_managed(entry, arg1, arg2, arg3, arg4).map_err(|error| {
            format!("managed plugin hosting unavailable/failed for {entry}: {error}")
        });
    }
    Ok(seh::call_plugin4(fallback, arg1, arg2, arg3, arg4))
}

/// Run one item through the plugin, preferring `XT_ProcessItemEx` so the
/// plugin gets a host-opened item handle.
#[cfg(windows)]
fn process_one(plugin: &plugin::Plugin, item_id: i32, managed_hosted: bool) -> Result<i32, String> {
    use crate::json::Json;

    if let Some(process_item_ex) = plugin.process_item_ex {
        let open = Json::object([
            ("volume", Json::Int(0)),
            ("item", Json::Int(i64::from(item_id))),
            ("flags", Json::Int(1)),
        ]);
        let handle = match protocol::request("open_item", open) {
            Ok(result) => result.get("handle").and_then(Json::as_u64).unwrap_or(0),
            Err(error) => {
                protocol::record_failure();
                eprintln!("wine-xwf-shim: open_item: {error}");
                0
            }
        };
        let (value, thrown) = call_entry(
            managed_hosted,
            process_item_ex as *const () as usize,
            "XT_ProcessItemEx",
            item_id as u32 as usize,
            handle as usize,
            0,
            0,
        )?;
        let result = if thrown {
            eprintln!(
                "wine-xwf-shim: XT_ProcessItemEx threw a foreign exception on item {item_id}"
            );
            protocol::record_failure();
            -1
        } else {
            value as i32
        };
        if handle != 0 {
            let close = Json::object([("handle", Json::Int(handle as i64))]);
            if let Err(error) = protocol::request("close", close) {
                protocol::record_failure();
                eprintln!("wine-xwf-shim: close: {error}");
            }
        }
        Ok(result)
    } else if let Some(process_item) = plugin.process_item {
        let (value, thrown) = call_entry(
            managed_hosted,
            process_item as *const () as usize,
            "XT_ProcessItem",
            item_id as u32 as usize,
            0,
            0,
            0,
        )?;
        Ok(if thrown {
            eprintln!("wine-xwf-shim: XT_ProcessItem threw a foreign exception on item {item_id}");
            protocol::record_failure();
            -1
        } else {
            value as i32
        })
    } else {
        protocol::record_failure();
        eprintln!("wine-xwf-shim: the plugin exports neither XT_ProcessItem nor XT_ProcessItemEx");
        Ok(-1)
    }
}

/// Tell the host the run cannot start, then fail.
#[cfg(windows)]
fn abort(message: &str) -> i32 {
    use crate::json::Json;

    eprintln!("wine-xwf-shim: {message}");
    let _ = protocol::request("abort", Json::object([("error", Json::string(message))]));
    clr::remove_bootstrap();
    1
}

/*
 * XWF_* host functions exported by wine-xwf-shim.exe.
 *
 * The shim executable exports these symbols, so an X-Tension DLL's import
 * table resolves against the process image that loaded it. Link the plugin
 * against the import library generated from exports.def:
 *
 *     x86_64-w64-mingw32-dlltool --dllname wine-xwf-shim.exe \
 *         --def exports.def --output-lib libwine_xwf_shim.a
 *
 * Signatures are the vendor's where the X-Tensions API documents them. The
 * two marked "shim-defined" are not in the current vendor function list;
 * they are this shim's ABI.
 */
#ifndef XWF_SHIM_H
#define XWF_SHIM_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Vendor-documented X-Tensions API signatures. */
INT64 __stdcall XWF_GetItemSize(LONG nItemID);
DWORD __stdcall XWF_Read(HANDLE hVolumeOrItem, INT64 nOffset, LPVOID lpBuffer,
                        DWORD nNumberOfBytesToRead);
INT64 __stdcall XWF_Write(HANDLE hVolume, INT64 nOffset, LPVOID lpBuffer,
                         DWORD nNumberOfBytesToWrite);
LPWSTR __stdcall XWF_GetItemName(DWORD nItemID);
HANDLE __stdcall XWF_OpenItem(HANDLE hVolume, LONG nItemID, DWORD nFlags);
VOID __stdcall XWF_Close(HANDLE hVolumeOrItem);
VOID __stdcall XWF_OutputMessage(LPWSTR lpMessage, DWORD nFlags);

/* Shim-defined: not in the current vendor function list. */
LONG __stdcall XWF_GetSelectedItems(LONG *lpItemIDs, LONG nMaxCount);
BOOL __stdcall XWF_ReportCell(LONG nItemID, INT64 nOfs, LONG nColumn, LPWSTR lpText);

#ifdef __cplusplus
}
#endif

#endif /* XWF_SHIM_H */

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

LONG __stdcall XWF_Label(LONG nItemID, LPWSTR lpLabelName, DWORD nFlags);
LONG __stdcall XWF_AddToReportTable(LONG nItemID, LPWSTR lpLabelName, DWORD nFlags);
LONG __stdcall XWF_GetLabels(LONG nItemID, LPWSTR lpBuffer, DWORD nBufLenAndMatchType);
LONG __stdcall XWF_GetReportTableAssocs(LONG nItemID, LPWSTR lpBuffer, DWORD nBufLenAndMatchType);
INT64 __stdcall XWF_GetProp(HANDLE hVolumeOrItem, DWORD nPropType, PVOID lpBuffer);
INT64 __stdcall XWF_GetItemInformation(LONG nItemID, LONG nInfoType, LPBOOL lpSuccess);
LONG __stdcall XWF_SetItemInformation(LONG nItemID, LONG nInfoType, INT64 nInfoValue);
VOID __stdcall XWF_GetVolumeName(HANDLE hVolume, LPWSTR lpBuffer, DWORD nType);
VOID __stdcall XWF_GetVolumeInformation(HANDLE hVolume, LPLONG lpFileSystem, LPDWORD lpBytesPerSector, LPDWORD lpSectorsPerCluster, PINT64 lpClusterCount, PINT64 lpFirstClusterSectorNo);
INT64 __stdcall XWF_GetSize(HANDLE hVolumeOrItem, LPVOID lpOptional);
BOOL __stdcall XWF_GetBlock(HANDLE hVolume, PINT64 lpStartOfs, PINT64 lpEndOfs);
BOOL __stdcall XWF_SetBlock(HANDLE hVolume, INT64 nStartOfs, INT64 nEndOfs);
INT64 __stdcall XWF_GetItemCount(HANDLE hVolume);
VOID __stdcall XWF_GetItemOfs(LONG nItemID, LPINT64 lpDefOfs, LPINT64 lpStartSector);
BOOL __stdcall XWF_SetItemOfs(LONG nItemID, INT64 nDefOfs, INT64 nStartSector);
LONG __stdcall XWF_GetItemParent(LONG nItemID);
BOOL __stdcall XWF_SetItemParent(LONG nChildItemID, LONG nParentItemID);
VOID __stdcall XWF_SetItemName(LONG nItemID, LPWSTR lpName);
BOOL __stdcall XWF_SetItemSize(LONG nItemID, INT64 nSize);
LONG __stdcall XWF_GetItemType(LONG nItemID, LPWSTR lpTypeDescr, DWORD nBufferLenAndFlags);
BOOL __stdcall XWF_AddComment(LONG nItemID, LPWSTR lpComment, DWORD nFlagsHowToAdd);
LPWSTR __stdcall XWF_GetComment(LONG nItemID);
BOOL __stdcall XWF_GetHashValue(LONG nItemID, LPVOID lpBuffer);
BOOL __stdcall XWF_SetHashValue(LONG nItemID, LPVOID lpHash, DWORD nParam);
LPVOID __stdcall XWF_GetReportTableInfo(LPVOID pReserved, LONG nReportTableID, PLONG lpOptional);
HANDLE __stdcall XWF_GetFirstEvObj(LPVOID pReserved);
HANDLE __stdcall XWF_GetNextEvObj(HANDLE hPrevEvidence, LPVOID pReserved);
HANDLE __stdcall XWF_GetEvObj(DWORD nEvObjID);
HANDLE __stdcall XWF_CreateEvObj(DWORD nType, LONG nDiskID, LPWSTR lpPath, PVOID pReserved);
HANDLE __stdcall XWF_DeleteEvObj(HANDLE hEvidence);
HANDLE __stdcall XWF_OpenEvObj(HANDLE hEvidence, DWORD nFlags);
VOID __stdcall XWF_CloseEvObj(HANDLE hEvidence);
INT64 __stdcall XWF_GetEvObjProp(HANDLE hEvidence, DWORD nPropType, PVOID lpBuffer);
INT64 __stdcall XWF_GetCaseProp(LPVOID pReserved, LONG nPropType, PVOID pBuffer, LONG nBufLen);
LPVOID __stdcall XWF_GetEvObjReportTableAssocs(HANDLE hEvidence, LONG nFlags, PLONG lpValue);
INT64 __stdcall XWF_GetVSProp(LONG nPropType, PVOID pBuffer);
LONG __stdcall XWF_AddSearchTerm(LPWSTR lpSearchTerm, DWORD nUsageFlags);
LPWSTR __stdcall XWF_GetSearchTerm(LONG nSearchTermID, LPVOID pReserved);
DWORD __stdcall XWF_ManageSearchTerm(LONG nSearchTermID, LONG nProperty, LPVOID pValue);
LONG __stdcall XWF_Search(struct SearchInfo* pSInfo, struct CodePages* pCPages);
LONG __stdcall XWF_AddEvent(struct EventInfo* pEvt);
DWORD __stdcall XWF_GetEvent(DWORD nEventNo, struct EventInfo* pEvt);
LONG __stdcall XWF_CreateItem(LPWSTR lpName, DWORD nCreationFlags);
LONG __stdcall XWF_CreateFile(LPWSTR pName, DWORD nCreationFlags, LONG nParentItemID, PVOID pSourceInfo);
LONG __stdcall XWF_FindItem(LONG nParentItemID, LPWSTR lpName, DWORD nFlags, LONG nSearchStartItemID);
LONG __stdcall XWF_FindItem1(LONG nParentItemID, LPWSTR lpName, DWORD nFlags, LONG nSearchStartItemID);
LONG __stdcall XWF_GetFileCount(LONG nDirID);
INT64 __stdcall XWF_SelectVolumeSnapshot(HANDLE hVolume);
DWORD __stdcall XWF_SectorIO(LONG nDrive, INT64 nSector, DWORD nCount, LPVOID lpBuffer, LPDWORD nFlags);
BOOL __stdcall XWF_GetSectorContents(HANDLE hVolume, INT64 nSectorNo, LPWSTR lpDescr, LPLONG lpItemID);
LPVOID __stdcall XWF_GetDriveInfo(struct DriveInfo* pDInfo);
LONG __stdcall XWF_GetCellText(LONG nItemID, LPVOID lpPointer, DWORD nFlags, WORD nColIndex, LPWSTR lpBuffer, DWORD nBufferLen);
BOOL __stdcall XWF_GetColumnTitle(WORD nWndNo, WORD nColIndex, LPWSTR lpBuffer, DWORD nBufferLen);
LONG __stdcall XWF_GetItemIDForSector(HANDLE hVolume, INT64 nSectorNo);
LPWSTR __stdcall XWF_GetText(HANDLE hItem, DWORD nFlags, PINTEGER lpnResult, PDWORD lpnBufUsedSize, PDWORD lpnBufAllocSize);
LONG __stdcall XWF_PrepareTextAccess(DWORD nFlags, LPSTR lpLangs);
LPWSTR __stdcall XWF_GetMetadata(LONG nItemID, HANDLE hItem);
LPWSTR __stdcall XWF_GetMetadataEx(HANDLE hItem, PDWORD lpnFlags);
BOOL __stdcall XWF_AddExtractedMetadata(LONG nItemID, LPWSTR lpComment, DWORD nFlagsHowToAdd);
LPWSTR __stdcall XWF_GetExtractedMetadata(LONG nItemID);
LONG __stdcall XWF_GetHashSetAssocs(LONG nItemID, LPWSTR lpBuffer, LONG nBufferLen);
LONG __stdcall XWF_AddSearchHit(struct SearchHitInfo* pInfo);
LONG __stdcall XWF_GetSearchHit(DWORD nSearchHitNo, struct SearchHitInfo* pInfo);
LONG __stdcall XWF_SetSearchHit(DWORD nSearchHitNo, struct SearchHitInfo* pInfo);
HANDLE __stdcall XWF_CreateContainer(LPWSTR lpFileName, DWORD nFlags, LPVOID pReserved);
LONG __stdcall XWF_CopyToContainer(HANDLE hContainer, HANDLE hItem, DWORD nFlags, DWORD nMode, INT64 nStartOfs, INT64 nEndOfs, LPVOID pReserved);
LONG __stdcall XWF_CloseContainer(HANDLE hContainer, LPVOID pReserved);
LPVOID __stdcall XWF_GetRasterImage(struct RasterImageInfo* pRIInfo);
LONG __stdcall XWF_SetItemType(LONG nItemID, LPWSTR lpTypeDescr, LONG nTypeStatus);
BOOL __stdcall XWF_ShouldStop(VOID);
VOID __stdcall XWF_ShowProgress(LPWSTR lpCaption, DWORD nFlags);
VOID __stdcall XWF_SetProgressPercentage(DWORD nPercent);
VOID __stdcall XWF_SetProgressDescription(LPWSTR lpStr);
VOID __stdcall XWF_HideProgress(VOID);
INT64 __stdcall XWF_GetUserInput(LPWSTR lpMessage, LPWSTR lpBuffer, DWORD nBufferLen, DWORD nFlags);
BOOL __stdcall XWF_ReleaseMem(PVOID lpBuffer);

/* Implemented against the host model: Mount/Unmount map a drive
 * letter with DefineDosDeviceW; GetWindow answers real hidden
 * data-window handles owned by the shim process (0 the data window,
 * 1-9 its child panels, 20-26 and 40-49 child buttons; window numbers
 * 0 and 1 both address the one data window set, higher numbers and
 * any other index answer NULL). */
BOOL __stdcall XWF_Mount(LONG nDirID, LPWSTR lpMountPath, LPVOID lpReserved);
BOOL __stdcall XWF_Unmount(LPWSTR lpMountPath);
HWND __stdcall XWF_GetWindow(WORD nWndNo, WORD nWndIndex);

/* XWF_SetItemDataRuns: the vendor documents no buffer layout (the
 * function is unimplemented there), so the shim defines one. The
 * item's data becomes the concatenation, in buffer order, of the
 * given byte ranges of the active volume:
 *
 *   struct XWF_DataRun { INT64 nOffset; INT64 nLength; };
 *   struct XWF_DataRuns { DWORD nCount; DWORD nReserved;
 *                         struct XWF_DataRun runs[nCount]; };
 *
 * nReserved is ignored (any value). At most 8192 runs; their total
 * length is at most 64 MiB; every offset and length must be
 * non-negative, offset + length must not overflow, and every range
 * must lie inside the volume (a zero-length range may start at most
 * at the volume end). Runs must not overlap; adjacent ranges and
 * zero-length ranges are allowed, and runs need not be sorted.
 * Only items created by this plugin (XWF_CreateItem /
 * XWF_CreateFile) may receive runs, whether or not they are open;
 * served evidence items are refused. A second valid call replaces
 * the first call's runs entirely (it does not append). A count of 0
 * restores the item's own bytes when runs were set, and is a no-op
 * success when none were set. A NULL buffer is ignored (no host
 * call); a non-NULL implausible buffer pointer is refused without
 * contacting the host. The function returns VOID: a rejected call
 * changes nothing (the shim counts and logs the failure, and the
 * host re-validates every run before modifying the item). */
VOID __stdcall XWF_SetItemDataRuns(LONG nItemID, LPVOID lpBuffer);

/* Shim-defined: not in the current vendor function list. */
LONG __stdcall XWF_GetSelectedItems(LONG *lpItemIDs, LONG nMaxCount);
BOOL __stdcall XWF_ReportCell(LONG nItemID, INT64 nOfs, LONG nColumn, LPWSTR lpText);

#ifdef __cplusplus
}
#endif

#endif /* XWF_SHIM_H */

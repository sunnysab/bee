// SPDX-License-Identifier: GPL-2.0-or-later
#include <efi.h>
#include <efilib.h>
#include "db_esl.h"

static EFI_GUID mokvar_guid = {
    0xc451ed2b, 0x9694, 0x45d3,
    {0xba, 0xba, 0xed, 0x9f, 0x89, 0x88, 0xa3, 0x89}
};

#pragma pack(push, 1)
struct mokvar_entry {
    char name[256];
    UINT64 data_size;
    UINT8 data[];
};
#pragma pack(pop)

EFI_STATUS efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *system) {
    InitializeLib(image, system);
    EFI_BOOT_SERVICES *bs = system->BootServices;
    UINTN total = (264 + db_esl_len) + (264 + 1) + 264;
    struct mokvar_entry *table = NULL;
    EFI_STATUS status = uefi_call_wrapper(bs->AllocatePool, 3, EfiLoaderData, total, (VOID **)&table);
    if (EFI_ERROR(status)) return status;
    ZeroMem(table, total);
    UINT8 *cursor = (UINT8 *)table;
    struct mokvar_entry *mok = (struct mokvar_entry *)cursor;
    CopyMem(mok->name, "MokListRT", 10);
    mok->data_size = db_esl_len;
    CopyMem(mok->data, db_esl, db_esl_len);
    cursor += 264 + db_esl_len;
    struct mokvar_entry *trusted = (struct mokvar_entry *)cursor;
    CopyMem(trusted->name, "MokListTrustedRT", 17);
    trusted->data_size = 1;
    trusted->data[0] = 1;
    status = uefi_call_wrapper(bs->InstallConfigurationTable, 2, &mokvar_guid, table);
    if (EFI_ERROR(status)) { Print(L"mokvar install: %r\n", status); return status; }
    EFI_LOADED_IMAGE *loaded = NULL;
    status = uefi_call_wrapper(bs->HandleProtocol, 3, image, &LoadedImageProtocol, (VOID **)&loaded);
    if (EFI_ERROR(status)) return status;
    EFI_DEVICE_PATH *path = FileDevicePath(loaded->DeviceHandle, L"\\EFI\\Bee\\guest.efi");
    if (!path) return EFI_OUT_OF_RESOURCES;
    EFI_HANDLE child = NULL;
    status = uefi_call_wrapper(bs->LoadImage, 6, FALSE, image, path, NULL, 0, &child);
    if (EFI_ERROR(status)) { Print(L"load guest: %r\n", status); return status; }
    UINTN exit_size = 0;
    CHAR16 *exit_data = NULL;
    status = uefi_call_wrapper(bs->StartImage, 3, child, &exit_size, &exit_data);
    Print(L"guest returned: %r\n", status);
    return status;
}

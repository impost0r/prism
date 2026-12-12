#ifndef RUNPE_H
#define RUNPE_H

#include "../../include/prism.h"

// Process hollowing targets with elevation potential
// "svchost"       - SeImpersonatePrivilege under service accounts
// "runtimebroker" - medium integrity, blends with UWP
// "dllhost"       - COM surrogate, common and ephemeral

BOOL runpe_hollow(PBYTE payload_pe, DWORD payload_size, const char* target_name, DWORD* out_pid);

#endif // RUNPE_H

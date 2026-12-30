// SPDX-License-Identifier: EUPL-1.2
// The weak defaults of mco_hooks.h: stock WLED's behaviour.
#include "mco_hooks.h"

__attribute__((weak)) bool mcoAdmitState(const uint8_t*, size_t, uint32_t) { return true; }
__attribute__((weak)) bool mcoAdmitApi() { return true; }

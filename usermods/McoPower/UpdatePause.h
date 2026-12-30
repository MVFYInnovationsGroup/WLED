// SPDX-License-Identifier: EUPL-1.2
#pragma once
// What the lights go through while a new firmware is stored. Portable, so the
// host tests run this exact code. References are to WLED 54ad04bd.
#include <stddef.h>

namespace mco_power {

// WLED's own update page calls resetSegments() here (ota_update.cpp:243),
// because it restarts either way. Ours can be interrupted and then goes on,
// so the sections, their looks and held pictures have to survive. The memory
// is in the effects' work buffers: free those and let each effect start over
// (FX_fcn.cpp:188,208). A section's own pixels are as many as after a reset.
//
// The strip has to be suspended. Its loop runs on another core, so nothing is
// touched while a frame is still being drawn (FX_fcn.cpp:1441,2183).
template <class Strip>
bool pauseEffects(Strip& strip) {
  strip.waitForIt();
  if (strip.isServicing()) return false;
  for (size_t i = 0; i < strip.getSegmentsNum(); ++i) {
    auto& section = strip.getSegment(i);
    // Frozen means a held picture or a pause. A reset would turn it black.
    if (!section.isActive() || section.freeze) continue;
    section.deallocateData();
    section.markForReset();
  }
  return true;
}

}  // namespace mco_power

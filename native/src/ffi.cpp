#include "argus/fastpath.hpp"
#include <new>

using Core = argus::FixedFlowShard<65536>;

extern "C" {
void* argus_core_create() noexcept { return new (std::nothrow) Core(); }
void argus_core_destroy(void* core) noexcept { delete static_cast<Core*>(core); }
int argus_core_process(void* core, const argus::TransitionInput* input,
                       argus::StateFeatureVector* output) noexcept {
    if (!core || !input || !output) return 0;
    return static_cast<Core*>(core)->update(*input, *output) ? 1 : 0;
}
}

#include "argus/fastpath.hpp"
#include <cassert>

int main() {
    argus::SpscRing<argus::StateFeatureVector, 4> queue;
    argus::StateFeatureVector item{};
    assert(!queue.pop(item));
    assert(queue.push(item));
    assert(queue.pop(item));
    auto* table = new argus::FixedFlowShard<64>();
    argus::TransitionInput first{42, 1'000'000, 100, 7, 3, 1, 2, 1};
    assert(table->update(first, item));
    assert(item.values[2] == 100.0f);
    assert(item.values[5] == 1.0f);
    argus::TransitionInput next{42, 1'010'000, 200, 7, 3, 1, 2, 1};
    assert(table->update(next, item));
    assert(item.values[1] == 10.0f);
    assert(item.values[3] == 150.0f);
    assert(item.values[6] == 2.0f);
    argus::TransitionInput reset{42, 1'020'000, 50, 8, 1, 1, 2, 7};
    assert(table->update(reset, item));
    assert(item.values[5] == 1.0f);
    delete table;
}

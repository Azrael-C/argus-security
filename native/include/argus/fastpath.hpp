#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace argus {

// Stable little-endian wire layout is checked on supported x86-64 targets.
struct StateFeatureVector {
    float values[8];  // dwell, interval, length, mean, variance, failures, repeats, flags
    std::uint32_t path_code;
    std::uint32_t guard_mask;
};
static_assert(sizeof(StateFeatureVector) == 40);
static_assert(std::is_trivially_copyable_v<StateFeatureVector>);

struct TransitionInput {
    std::uint64_t flow_key;       // nonzero stable hash of directional flow
    std::uint64_t timestamp_us;
    std::uint32_t payload_length;
    std::uint32_t edge_id;
    std::uint32_t guard_mask;
    std::uint16_t state_id;
    std::uint8_t flags;
    std::uint8_t auth_flags;   // bit 0 failed, bit 1 reset failures, bit 2 reset dwell
};

template<typename T, std::size_t Capacity>
class SpscRing {
    static_assert(Capacity >= 2 && (Capacity & (Capacity - 1)) == 0);
    static_assert(std::is_trivially_copyable_v<T>);
public:
    bool push(const T& value) noexcept {
        const auto head = head_.load(std::memory_order_relaxed);
        if (head - tail_.load(std::memory_order_acquire) == Capacity) return false;
        items_[head & (Capacity - 1)] = value;
        head_.store(head + 1, std::memory_order_release);
        return true;
    }

    bool pop(T& value) noexcept {
        const auto tail = tail_.load(std::memory_order_relaxed);
        if (tail == head_.load(std::memory_order_acquire)) return false;
        value = items_[tail & (Capacity - 1)];
        tail_.store(tail + 1, std::memory_order_release);
        return true;
    }

private:
    std::array<T, Capacity> items_{};
    alignas(64) std::atomic<std::uint64_t> head_{0};
    alignas(64) std::atomic<std::uint64_t> tail_{0};
};

// A flow shard has one owner thread. Partition flow keys across shards for
// concurrent processing without locks; no allocation occurs during update.
template<std::size_t Capacity>
class FixedFlowShard {
    static_assert(Capacity >= 64 && (Capacity & (Capacity - 1)) == 0);
    struct Slot {
        std::uint64_t key = 0;
        std::uint64_t entered_us = 0;
        std::uint64_t last_us = 0;
        std::uint64_t packets = 0;
        double sum = 0;
        double sum_sq = 0;
        std::uint32_t path_code = 2166136261u;
        std::uint32_t last_edge = 0;
        std::uint32_t repeats = 0;
        std::uint32_t failures = 0;
        std::uint16_t state = 0;
    };
public:
    // At most 32 probes: deterministic upper bound; overload returns false.
    bool update(const TransitionInput& in, StateFeatureVector& out) noexcept {
        if (!in.flow_key) return false;
        Slot* slot = nullptr;
        const std::size_t start = static_cast<std::size_t>(in.flow_key) & (Capacity - 1);
        for (std::size_t i = 0; i < 32; ++i) {
            Slot& candidate = slots_[(start + i) & (Capacity - 1)];
            if (candidate.key == in.flow_key) { slot = &candidate; break; }
            if (candidate.key == 0 || (in.timestamp_us > candidate.last_us &&
                                        in.timestamp_us - candidate.last_us > ttl_us_)) {
                candidate = Slot{};
                candidate.key = in.flow_key;
                candidate.entered_us = in.timestamp_us;
                candidate.last_us = in.timestamp_us;
                candidate.state = in.state_id;
                slot = &candidate;
                break;
            }
        }
        if (!slot || in.timestamp_us < slot->last_us) return false;
        const auto interval = in.timestamp_us - slot->last_us;
        const auto dwell = in.timestamp_us - slot->entered_us;
        if (slot->state != in.state_id) {
            slot->state = in.state_id;
            slot->entered_us = in.timestamp_us;
        }
        if (in.auth_flags & 4) slot->entered_us = in.timestamp_us;
        slot->last_us = in.timestamp_us;
        ++slot->packets;
        slot->sum += in.payload_length;
        slot->sum_sq += static_cast<double>(in.payload_length) * in.payload_length;
        if (in.auth_flags & 2) slot->failures = 0;
        if (in.auth_flags & 1) ++slot->failures;
        slot->repeats = in.edge_id == slot->last_edge ? slot->repeats + 1 : 1;
        slot->last_edge = in.edge_id;
        slot->path_code = (slot->path_code ^ in.edge_id) * 16777619u;
        const double mean = slot->sum / slot->packets;
        const double variance = slot->sum_sq / slot->packets - mean * mean;
        out = StateFeatureVector{{static_cast<float>(dwell / 1000.0),
                                  static_cast<float>(interval / 1000.0),
                                  static_cast<float>(in.payload_length),
                                  static_cast<float>(mean),
                                  static_cast<float>(variance > 0 ? variance : 0),
                                  static_cast<float>(slot->failures),
                                  static_cast<float>(slot->repeats),
                                  static_cast<float>(in.flags)},
                                 slot->path_code, in.guard_mask};
        return true;
    }

private:
    std::array<Slot, Capacity> slots_{};
    std::uint64_t ttl_us_ = 300'000'000;
};

}  // namespace argus

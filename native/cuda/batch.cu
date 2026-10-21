#include "argus/fastpath.hpp"
#include <cuda_runtime.h>
#include <cmath>
#include <cstdint>
#include <new>

namespace {
constexpr int kWidth = 8;
constexpr int kHidden = 4;
constexpr int kPayload = 2048;
struct PacketSlot { std::uint16_t length; unsigned char bytes[kPayload]; };
struct Batch {
    int capacity = 0;
    argus::StateFeatureVector* host_vectors = nullptr;
    argus::StateFeatureVector* device_vectors = nullptr;
    PacketSlot* host_packets = nullptr;
    PacketSlot* device_packets = nullptr;
    float* device_scores = nullptr;
    float* device_entropy = nullptr;
    std::uint8_t* device_matches = nullptr;
};
__constant__ float w1[kWidth * kHidden];
__constant__ float b1[kHidden];
__constant__ float w2[kHidden * kWidth];
__constant__ float b2[kWidth];
__constant__ unsigned char pattern[32];

__global__ void autoencoder(const argus::StateFeatureVector* input, float* output, int count) {
    const int index = blockIdx.x * blockDim.x + threadIdx.x;
    if (index >= count) return;
    float hidden[kHidden];
    for (int h = 0; h < kHidden; ++h) {
        float value = b1[h];
        for (int i = 0; i < kWidth; ++i) value += input[index].values[i] * w1[i * kHidden + h];
        hidden[h] = fmaxf(value, 0.0f);
    }
    float error = 0.0f;
    for (int i = 0; i < kWidth; ++i) {
        float value = b2[i];
        for (int h = 0; h < kHidden; ++h) value += hidden[h] * w2[h * kWidth + i];
        const float difference = input[index].values[i] - value;
        error += difference * difference;
    }
    output[index] = error / kWidth;
}

__global__ void inspect_packets(const PacketSlot* input, float* entropy,
                                std::uint8_t* matches, int count, int pattern_length) {
    const int index = blockIdx.x * blockDim.x + threadIdx.x;
    if (index >= count) return;
    unsigned int histogram[256] = {};
    const int length = min(static_cast<int>(input[index].length), kPayload);
    for (int i = 0; i < length; ++i) ++histogram[input[index].bytes[i]];
    float result = 0.0f;
    if (length > 0) {
        for (int i = 0; i < 256; ++i) {
            if (histogram[i]) {
                const float p = static_cast<float>(histogram[i]) / length;
                result -= p * log2f(p);
            }
        }
    }
    entropy[index] = result;
    std::uint8_t found = 0;
    if (pattern_length > 0) {
        for (int offset = 0; offset <= length - pattern_length && !found; ++offset) {
            int matched = 1;
            for (int i = 0; i < pattern_length; ++i) {
                if (input[index].bytes[offset + i] != pattern[i]) { matched = 0; break; }
            }
            found = matched;
        }
    }
    matches[index] = found;
}
}

extern "C" {
void* argus_cuda_create(int capacity) {
    if (capacity < 1 || capacity > 4096) return nullptr;
    int device = 0;
    cudaDeviceProp properties{};
    if (cudaGetDevice(&device) != cudaSuccess ||
        cudaGetDeviceProperties(&properties, device) != cudaSuccess ||
        !properties.canMapHostMemory) return nullptr;
    auto* batch = new (std::nothrow) Batch();
    if (!batch) return nullptr;
    batch->capacity = capacity;
    if (cudaHostAlloc(reinterpret_cast<void**>(&batch->host_vectors),
                      capacity * sizeof(argus::StateFeatureVector), cudaHostAllocMapped) != cudaSuccess ||
        cudaHostGetDevicePointer(reinterpret_cast<void**>(&batch->device_vectors),
                                 batch->host_vectors, 0) != cudaSuccess ||
        cudaHostAlloc(reinterpret_cast<void**>(&batch->host_packets),
                      capacity * sizeof(PacketSlot), cudaHostAllocMapped) != cudaSuccess ||
        cudaHostGetDevicePointer(reinterpret_cast<void**>(&batch->device_packets),
                                 batch->host_packets, 0) != cudaSuccess ||
        cudaMalloc(reinterpret_cast<void**>(&batch->device_scores), capacity * sizeof(float)) != cudaSuccess ||
        cudaMalloc(reinterpret_cast<void**>(&batch->device_entropy), capacity * sizeof(float)) != cudaSuccess ||
        cudaMalloc(reinterpret_cast<void**>(&batch->device_matches), capacity) != cudaSuccess) {
        if (batch->device_scores) cudaFree(batch->device_scores);
        if (batch->device_entropy) cudaFree(batch->device_entropy);
        if (batch->device_matches) cudaFree(batch->device_matches);
        if (batch->host_packets) cudaFreeHost(batch->host_packets);
        if (batch->host_vectors) cudaFreeHost(batch->host_vectors);
        delete batch;
        return nullptr;
    }
    return batch;
}

void argus_cuda_destroy(void* handle) {
    auto* batch = static_cast<Batch*>(handle);
    if (!batch) return;
    cudaFree(batch->device_scores);
    cudaFree(batch->device_entropy);
    cudaFree(batch->device_matches);
    cudaFreeHost(batch->host_packets);
    cudaFreeHost(batch->host_vectors);
    delete batch;
}

argus::StateFeatureVector* argus_cuda_host_vectors(void* handle) {
    return handle ? static_cast<Batch*>(handle)->host_vectors : nullptr;
}
void* argus_cuda_host_packets(void* handle) {
    return handle ? static_cast<Batch*>(handle)->host_packets : nullptr;
}

int argus_cuda_model(const float* first, const float* first_bias,
                     const float* second, const float* second_bias) {
    if (!first || !first_bias || !second || !second_bias) return 0;
    return cudaMemcpyToSymbol(w1, first, sizeof(float) * 32) == cudaSuccess &&
           cudaMemcpyToSymbol(b1, first_bias, sizeof(float) * 4) == cudaSuccess &&
           cudaMemcpyToSymbol(w2, second, sizeof(float) * 32) == cudaSuccess &&
           cudaMemcpyToSymbol(b2, second_bias, sizeof(float) * 8) == cudaSuccess;
}

int argus_cuda_run(void* handle, int count, const unsigned char* needle, int needle_length,
                   float* scores, float* entropy, std::uint8_t* matches) {
    auto* batch = static_cast<Batch*>(handle);
    if (!batch || count < 0 || count > batch->capacity || needle_length < 0 || needle_length > 32 ||
        !scores || !entropy || !matches || (needle_length && !needle)) return 0;
    if (needle_length && cudaMemcpyToSymbol(pattern, needle, needle_length) != cudaSuccess) return 0;
    const int blocks = (count + 127) / 128;
    if (blocks) {
        autoencoder<<<blocks, 128>>>(batch->device_vectors, batch->device_scores, count);
        inspect_packets<<<blocks, 128>>>(batch->device_packets, batch->device_entropy,
                                          batch->device_matches, count, needle_length);
        if (cudaGetLastError() != cudaSuccess || cudaDeviceSynchronize() != cudaSuccess) return 0;
    }
    return cudaMemcpy(scores, batch->device_scores, count * sizeof(float), cudaMemcpyDeviceToHost) == cudaSuccess &&
           cudaMemcpy(entropy, batch->device_entropy, count * sizeof(float), cudaMemcpyDeviceToHost) == cudaSuccess &&
           cudaMemcpy(matches, batch->device_matches, count, cudaMemcpyDeviceToHost) == cudaSuccess;
}
}

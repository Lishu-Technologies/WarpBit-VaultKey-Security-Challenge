__device__ __forceinline__ void fwht128_inreg(float& v0, float& v1, float& v2, float& v3, int lane) {
    float a0 = v0 + v1, a1 = v0 - v1;
    float a2 = v2 + v3, a3 = v2 - v3;
    v0 = a0 + a2; v1 = a1 + a3;
    v2 = a0 - a2; v3 = a1 - a3;
#pragma unroll
    for (int mask = 1; mask <= 16; mask <<= 1) {
        const float sgn = (lane & mask) ? -1.0f : 1.0f;
        float o0 = WB_SHFL_XOR_32(v0, mask);
        float o1 = WB_SHFL_XOR_32(v1, mask);
        float o2 = WB_SHFL_XOR_32(v2, mask);
        float o3 = WB_SHFL_XOR_32(v3, mask);
        v0 = o0 + sgn * v0;
        v1 = o1 + sgn * v1;
        v2 = o2 + sgn * v2;
        v3 = o3 + sgn * v3;
    }
}


__device__ __forceinline__ float keyed_rand_sign128(int idx, u32 m0, u32 m1, u32 m2, u32 m3) {
    int w = idx >> 5;
    u32 word = (w == 0) ? m0 : ((w == 1) ? m1 : ((w == 2) ? m2 : m3));
    return ((word >> (idx & 31)) & 1u) ? -1.0f : 1.0f;
}

__device__ __forceinline__ float v7_rand_sign128(int idx) {
    // Deterministic 128-bit Rademacher sign vector derived from SHA256("WarpBit-v0.7-RandSign-H128")
    return keyed_rand_sign128(idx, 0x5e014053u, 0x26d1fb64u, 0x29f5f284u, 0x86e7ad3au);
}

// WarpBit v0.9 VaultKey v2: Key-by-value Rand-Sign H_128 (ZERO __constant__ races, 0% overhead, H4+256S!)
__global__ void h4_randh128_keyed_fp16_kernel(
    const u16* __restrict__ x_in,
    u16* __restrict__ x_out,
    int total_blocks,
    u32 m0, u32 m1, u32 m2, u32 m3
) {
    const int warp_id = (blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    if (warp_id >= total_blocks) return;
    const int lane = threadIdx.x & 31;
    const int i0 = lane << 2;
    const size_t base = (size_t)warp_id * 128 + i0;

    const uint2 raw = *reinterpret_cast<const uint2*>(x_in + base);
    float v0 = h4_f32((u16)(raw.x & 0xffffu)) * keyed_rand_sign128(i0 + 0, m0, m1, m2, m3);
    float v1 = h4_f32((u16)(raw.x >> 16))     * keyed_rand_sign128(i0 + 1, m0, m1, m2, m3);
    float v2 = h4_f32((u16)(raw.y & 0xffffu)) * keyed_rand_sign128(i0 + 2, m0, m1, m2, m3);
    float v3 = h4_f32((u16)(raw.y >> 16))     * keyed_rand_sign128(i0 + 3, m0, m1, m2, m3);

    fwht128_inreg(v0, v1, v2, v3, lane);

    constexpr float INV_SQRT128 = 0.08838834764831845f;
    uint2 out;
    out.x = (u32)h4_f16(v0 * INV_SQRT128) | ((u32)h4_f16(v1 * INV_SQRT128) << 16);
    out.y = (u32)h4_f16(v2 * INV_SQRT128) | ((u32)h4_f16(v3 * INV_SQRT128) << 16);
    *reinterpret_cast<uint2*>(x_out + base) = out;
}

__global__ void h4_randh128_keyed_bf16_kernel(
    const wb_bf16* __restrict__ x_in,
    wb_bf16* __restrict__ x_out,
    int total_blocks,
    u32 m0, u32 m1, u32 m2, u32 m3
) {
    const int warp_id = (blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    if (warp_id >= total_blocks) return;
    const int lane = threadIdx.x & 31;
    const int i0 = lane << 2;
    const size_t base = (size_t)warp_id * 128 + i0;

    const uint2 raw = *reinterpret_cast<const uint2*>(x_in + base);
    const wb_bf162* p2 = reinterpret_cast<const wb_bf162*>(&raw);
    float2 f01 = wb_bf162_to_f32x2(p2[0]);
    float2 f23 = wb_bf162_to_f32x2(p2[1]);
    float v0 = f01.x * keyed_rand_sign128(i0 + 0, m0, m1, m2, m3);
    float v1 = f01.y * keyed_rand_sign128(i0 + 1, m0, m1, m2, m3);
    float v2 = f23.x * keyed_rand_sign128(i0 + 2, m0, m1, m2, m3);
    float v3 = f23.y * keyed_rand_sign128(i0 + 3, m0, m1, m2, m3);

    fwht128_inreg(v0, v1, v2, v3, lane);

    constexpr float INV_SQRT128 = 0.08838834764831845f;
    uint2 out;
    wb_bf162* o2 = reinterpret_cast<wb_bf162*>(&out);
    o2[0] = wb_f32x2_to_bf162(v0 * INV_SQRT128, v1 * INV_SQRT128);
    o2[1] = wb_f32x2_to_bf162(v2 * INV_SQRT128, v3 * INV_SQRT128);
    *reinterpret_cast<uint2*>(x_out + base) = out;
}


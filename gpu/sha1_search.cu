#include <cuda_runtime.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

extern "C" {
#include "sha1.h"
}

namespace {

constexpr unsigned int kThreadsPerBlock = 256;
constexpr unsigned long long kMaxCandidatesPerLaunch = 1ULL << 24;
constexpr int kDigestSize = SHA1_BLOCK_SIZE;

// Rotates a 32-bit word left for SHA-1 operations.
__device__ __forceinline__ WORD rotate_left(WORD value, unsigned int bits)
{
	return (value << bits) | (value >> (32 - bits));
}

// Performs SHA-1's 80-round compression on one 512-bit block on the GPU.
__device__ void sha1_device_transform(SHA1_CTX* ctx, const BYTE data[])
{
	WORD a, b, c, d, e, i, j, t, words[80];

	for (i = 0, j = 0; i < 16; ++i, j += 4) {
		words[i] = ((WORD)data[j] << 24) | ((WORD)data[j + 1] << 16) |
		           ((WORD)data[j + 2] << 8) | (WORD)data[j + 3];
	}
	for (; i < 80; ++i) {
		words[i] = words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16];
		words[i] = rotate_left(words[i], 1);
	}

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];

	for (i = 0; i < 20; ++i) {
		t = rotate_left(a, 5) + ((b & c) | (~b & d)) + e + ctx->k[0] + words[i];
		e = d;
		d = c;
		c = rotate_left(b, 30);
		b = a;
		a = t;
	}
	for (; i < 40; ++i) {
		t = rotate_left(a, 5) + (b ^ c ^ d) + e + ctx->k[1] + words[i];
		e = d;
		d = c;
		c = rotate_left(b, 30);
		b = a;
		a = t;
	}
	for (; i < 60; ++i) {
		t = rotate_left(a, 5) + ((b & c) | (b & d) | (c & d)) +
		    e + ctx->k[2] + words[i];
		e = d;
		d = c;
		c = rotate_left(b, 30);
		b = a;
		a = t;
	}
	for (; i < 80; ++i) {
		t = rotate_left(a, 5) + (b ^ c ^ d) + e + ctx->k[3] + words[i];
		e = d;
		d = c;
		c = rotate_left(b, 30);
		b = a;
		a = t;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
}

// Adds message bytes to the context and transforms each complete 64-byte block.
__device__ void sha1_device_update(SHA1_CTX* ctx, const BYTE data[], size_t length)
{
	for (size_t i = 0; i < length; ++i) {
		ctx->data[ctx->datalen++] = data[i];
		if (ctx->datalen == 64) {
			sha1_device_transform(ctx, ctx->data);
			ctx->bitlen += 512;
			ctx->datalen = 0;
		}
	}
}

// Applies SHA-1 padding and writes the final 20-byte digest.
__device__ void sha1_device_final(SHA1_CTX* ctx, BYTE digest[])
{
	WORD i = ctx->datalen;
	if (ctx->datalen < 56) {
		ctx->data[i++] = 0x80;
		while (i < 56)
			ctx->data[i++] = 0;
	}
	else {
		ctx->data[i++] = 0x80;
		while (i < 64)
			ctx->data[i++] = 0;
		sha1_device_transform(ctx, ctx->data);
		for (i = 0; i < 56; ++i)
			ctx->data[i] = 0;
	}

	ctx->bitlen += ctx->datalen * 8;
	ctx->data[63] = (BYTE)ctx->bitlen;
	ctx->data[62] = (BYTE)(ctx->bitlen >> 8);
	ctx->data[61] = (BYTE)(ctx->bitlen >> 16);
	ctx->data[60] = (BYTE)(ctx->bitlen >> 24);
	ctx->data[59] = (BYTE)(ctx->bitlen >> 32);
	ctx->data[58] = (BYTE)(ctx->bitlen >> 40);
	ctx->data[57] = (BYTE)(ctx->bitlen >> 48);
	ctx->data[56] = (BYTE)(ctx->bitlen >> 56);
	sha1_device_transform(ctx, ctx->data);

	for (i = 0; i < 4; ++i) {
		digest[i] = (BYTE)(ctx->state[0] >> (24 - i * 8));
		digest[i + 4] = (BYTE)(ctx->state[1] >> (24 - i * 8));
		digest[i + 8] = (BYTE)(ctx->state[2] >> (24 - i * 8));
		digest[i + 12] = (BYTE)(ctx->state[3] >> (24 - i * 8));
		digest[i + 16] = (BYTE)(ctx->state[4] >> (24 - i * 8));
	}
}

// Checks whether a digest ends with the requested hexadecimal suffix.
__device__ bool device_matches_suffix(const BYTE digest[kDigestSize],
                                      const char* suffix, int length)
{
	const int first_nibble = 40 - length;
	for (int i = 0; i < length; ++i) {
		const int nibble = first_nibble + i;
		const BYTE byte = digest[nibble / 2];
		const int value = (nibble & 1) ? (byte & 0x0f) : (byte >> 4);
		const int target = suffix[i] <= '9'
			? suffix[i] - '0'
			: suffix[i] - 'a' + 10;
		if (value != target)
			return false;
	}
	return true;
}

// Tests one nonce per CUDA thread and records the lowest matching nonce.
__global__ void search_kernel(const SHA1_CTX* base_context, const char* suffix,
                              int suffix_length, unsigned long long start_nonce,
                              unsigned long long attempts,
                              unsigned long long* found_nonce, int* found_flag)
{
	const unsigned long long index =
		static_cast<unsigned long long>(blockIdx.x) * blockDim.x + threadIdx.x;
	if (index >= attempts)
		return;

	const unsigned long long nonce = start_nonce + index;
	BYTE nonce_bytes[8];
	for (int i = 0; i < 8; ++i)
		nonce_bytes[i] = (BYTE)(nonce >> (i * 8));

	SHA1_CTX context = *base_context;
	BYTE digest[kDigestSize];
	sha1_device_update(&context, nonce_bytes, sizeof(nonce_bytes));
	sha1_device_final(&context, digest);
	if (device_matches_suffix(digest, suffix, suffix_length)) {
		atomicMin(found_nonce, nonce);
		atomicExch(found_flag, 1);
	}
}

// Reports CUDA runtime errors and exits if an operation failed.
void check_cuda(cudaError_t result, const char* operation)
{
	if (result != cudaSuccess) {
		std::fprintf(stderr, "CUDA error during %s: %s\n", operation,
		             cudaGetErrorString(result));
		std::exit(EXIT_FAILURE);
	}
}

// Converts a lowercase hexadecimal character to its numeric value.
int hex_value(char value)
{
	if (value >= '0' && value <= '9')
		return value - '0';
	if (value >= 'a' && value <= 'f')
		return value - 'a' + 10;
	return -1;
}

// Decodes an even-length hexadecimal string into bytes.
bool parse_hex_buffer(const char* text, std::vector<BYTE>* buffer)
{
	const size_t length = std::strlen(text);
	if (length % 2 != 0)
		return false;
	buffer->resize(length / 2);
	for (size_t i = 0; i < buffer->size(); ++i) {
		const int high = hex_value(text[i * 2]);
		const int low = hex_value(text[i * 2 + 1]);
		if (high < 0 || low < 0)
			return false;
		(*buffer)[i] = static_cast<BYTE>((high << 4) | low);
	}
	return true;
}

// Parses a non-negative decimal integer.
bool parse_unsigned(const char* text, unsigned long long* value)
{
	if (text[0] == '\0' || text[0] == '-')
		return false;
	errno = 0;
	char* end = nullptr;
	const unsigned long long parsed = std::strtoull(text, &end, 10);
	if (errno == ERANGE || end == text || *end != '\0')
		return false;
	*value = parsed;
	return true;
}

// Checks whether a host-computed digest ends with the requested suffix.
bool host_matches_suffix(const BYTE digest[kDigestSize], const std::string& suffix)
{
	const int first_nibble = 40 - static_cast<int>(suffix.size());
	for (int i = 0; i < static_cast<int>(suffix.size()); ++i) {
		const int nibble = first_nibble + i;
		const BYTE byte = digest[nibble / 2];
		const int value = (nibble & 1) ? (byte & 0x0f) : (byte >> 4);
		const int target = hex_value(suffix[static_cast<size_t>(i)]);
		if (value != target)
			return false;
	}
	return true;
}

// Encodes a nonce as an 8-byte little-endian value.
void encode_nonce(unsigned long long nonce, BYTE bytes[8])
{
	for (int i = 0; i < 8; ++i)
		bytes[i] = static_cast<BYTE>(nonce >> (i * 8));
}

// Prints a 20-byte SHA-1 digest in lowercase hexadecimal.
void print_digest(const BYTE digest[kDigestSize])
{
	for (int i = 0; i < kDigestSize; ++i)
		std::printf("%02x", digest[i]);
}

} // namespace

// Validates arguments, runs the CUDA search, verifies its result, and prints timings.
int main(int argc, char** argv)
{
	if (argc < 4 || argc > 5) {
		std::fprintf(stderr,
		             "Usage: %s <buffer-hex> <lowercase-hex-suffix> <attempts> "
		             "[start-nonce]\n",
		             argv[0]);
		return EXIT_FAILURE;
	}

	std::vector<BYTE> buffer;
	if (!parse_hex_buffer(argv[1], &buffer)) {
		std::fprintf(stderr, "Error: input buffer must be valid even-length lowercase hex.\n");
		return EXIT_FAILURE;
	}
	const std::string suffix(argv[2]);
	if (suffix.empty() || suffix.size() > 40) {
		std::fprintf(stderr, "Error: suffix must contain 1 to 40 lowercase hex digits.\n");
		return EXIT_FAILURE;
	}
	for (char value : suffix) {
		if (hex_value(value) < 0) {
			std::fprintf(stderr, "Error: suffix must use lowercase hexadecimal characters.\n");
			return EXIT_FAILURE;
		}
	}

	unsigned long long attempts = 0;
	unsigned long long start_nonce = 0;
	if (!parse_unsigned(argv[3], &attempts) || attempts == 0) {
		std::fprintf(stderr, "Error: attempts must be a positive integer.\n");
		return EXIT_FAILURE;
	}
	if (argc == 5 && !parse_unsigned(argv[4], &start_nonce)) {
		std::fprintf(stderr, "Error: start nonce must be an unsigned integer.\n");
		return EXIT_FAILURE;
	}
	if (attempts - 1 > std::numeric_limits<unsigned long long>::max() - start_nonce) {
		std::fprintf(stderr, "Error: nonce range overflows 64-bit unsigned integers.\n");
		return EXIT_FAILURE;
	}
	if (buffer.size() > std::numeric_limits<unsigned long long>::max() / 8 - 8) {
		std::fprintf(stderr, "Error: input buffer is too long for SHA-1 length encoding.\n");
		return EXIT_FAILURE;
	}

	int device_count = 0;
	check_cuda(cudaGetDeviceCount(&device_count), "querying CUDA devices");
	if (device_count == 0) {
		std::fprintf(stderr, "Error: no CUDA-capable GPU was found.\n");
		return EXIT_FAILURE;
	}
	cudaDeviceProp device_properties;
	check_cuda(cudaGetDeviceProperties(&device_properties, 0),
	           "querying GPU properties");

	// Pre-hash the common input once, then clone its SHA-1 state per nonce.
	SHA1_CTX base_context;
	sha1_init(&base_context);
	sha1_update(&base_context, buffer.empty() ? nullptr : buffer.data(), buffer.size());

	SHA1_CTX* device_base_context = nullptr;
	char* device_suffix = nullptr;
	unsigned long long* device_found_nonce = nullptr;
	int* device_found_flag = nullptr;
	check_cuda(cudaMalloc(&device_base_context, sizeof(base_context)),
	           "allocating base SHA-1 state");
	check_cuda(cudaMalloc(&device_suffix, suffix.size()), "allocating suffix");
	check_cuda(cudaMalloc(&device_found_nonce, sizeof(*device_found_nonce)),
	           "allocating result nonce");
	check_cuda(cudaMalloc(&device_found_flag, sizeof(*device_found_flag)),
	           "allocating result flag");
	check_cuda(cudaMemcpy(device_base_context, &base_context, sizeof(base_context),
	                      cudaMemcpyHostToDevice), "copying base SHA-1 state");
	check_cuda(cudaMemcpy(device_suffix, suffix.data(), suffix.size(),
	                      cudaMemcpyHostToDevice), "copying suffix");
	const unsigned long long no_result =
		std::numeric_limits<unsigned long long>::max();
	const int no_match = 0;
	check_cuda(cudaMemcpy(device_found_nonce, &no_result, sizeof(no_result),
	                      cudaMemcpyHostToDevice), "initializing result nonce");
	check_cuda(cudaMemcpy(device_found_flag, &no_match, sizeof(no_match),
	                      cudaMemcpyHostToDevice), "initializing result flag");

	cudaEvent_t start_event;
	cudaEvent_t stop_event;
	check_cuda(cudaEventCreate(&start_event), "creating kernel start event");
	check_cuda(cudaEventCreate(&stop_event), "creating kernel stop event");
	check_cuda(cudaEventRecord(start_event), "starting kernel timer");
	unsigned long long processed = 0;
	while (processed < attempts) {
		const unsigned long long chunk_count =
			(attempts - processed < kMaxCandidatesPerLaunch)
				? attempts - processed
				: kMaxCandidatesPerLaunch;
		const unsigned int blocks = static_cast<unsigned int>(
			(chunk_count - 1) / kThreadsPerBlock + 1);
		search_kernel<<<blocks, kThreadsPerBlock>>>(
			device_base_context, device_suffix, static_cast<int>(suffix.size()),
			start_nonce + processed, chunk_count, device_found_nonce,
			device_found_flag);
		check_cuda(cudaGetLastError(), "launching search kernel chunk");
		processed += chunk_count;
	}
	check_cuda(cudaEventRecord(stop_event), "stopping kernel timer");
	check_cuda(cudaEventSynchronize(stop_event), "waiting for search kernel");
	float kernel_milliseconds = 0.0f;
	check_cuda(cudaEventElapsedTime(&kernel_milliseconds, start_event, stop_event),
	           "measuring search kernel");

	unsigned long long found_nonce = no_result;
	int found = 0;
	check_cuda(cudaMemcpy(&found_nonce, device_found_nonce, sizeof(found_nonce),
	                      cudaMemcpyDeviceToHost), "copying result nonce");
	check_cuda(cudaMemcpy(&found, device_found_flag, sizeof(found),
	                      cudaMemcpyDeviceToHost), "copying result flag");
	check_cuda(cudaEventDestroy(start_event), "destroying kernel start event");
	check_cuda(cudaEventDestroy(stop_event), "destroying kernel stop event");
	check_cuda(cudaFree(device_base_context), "freeing base SHA-1 state");
	check_cuda(cudaFree(device_suffix), "freeing suffix");
	check_cuda(cudaFree(device_found_nonce), "freeing result nonce");
	check_cuda(cudaFree(device_found_flag), "freeing result flag");

	std::printf("GPU: %s\n", device_properties.name);
	if (device_properties.major == 8 && device_properties.minor == 6) {
		// Ampere compute capability 8.6 has 128 CUDA cores per multiprocessor.
		std::printf("CUDA cores: %d\n", device_properties.multiProcessorCount * 128);
	}
	else {
		std::printf("CUDA cores: unavailable for compute capability %d.%d\n",
		            device_properties.major, device_properties.minor);
	}
	std::printf("GPU kernel: %.3f ms\n", kernel_milliseconds);
	if (found) {
		BYTE nonce_bytes[8];
		BYTE digest[kDigestSize];
		SHA1_CTX verify_context = base_context;
		encode_nonce(found_nonce, nonce_bytes);
		sha1_update(&verify_context, nonce_bytes, sizeof(nonce_bytes));
		sha1_final(&verify_context, digest);
		if (!host_matches_suffix(digest, suffix)) {
			std::fprintf(stderr, "Error: CPU verification of the GPU result failed.\n");
			return EXIT_FAILURE;
		}
		std::printf("GPU match: nonce=%llu digest=", found_nonce);
		print_digest(digest);
		std::putchar('\n');
	}
	else {
		std::printf("GPU: no match in %llu candidates\n", attempts);
	}
	return EXIT_SUCCESS;
}

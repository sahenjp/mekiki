#ifndef MEKIKI_KERNELS_H
#define MEKIKI_KERNELS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MEKIKI_BYTE_NUL 1u
#define MEKIKI_BYTE_ESC 2u
#define MEKIKI_BYTE_CTRL 4u
#define MEKIKI_BYTE_NON_ASCII 8u

uint32_t mekiki_c_hamming64(uint64_t a, uint64_t b);
uint32_t mekiki_c_crc32c(const uint8_t *data, size_t len);
size_t mekiki_c_count_byte(const uint8_t *data, size_t len, uint8_t needle);
size_t mekiki_c_count_ascii_printable(const uint8_t *data, size_t len);
int mekiki_c_find_bytes(const uint8_t *haystack, size_t hlen,
                        const uint8_t *needle, size_t nlen, size_t *out_pos);
int mekiki_c_xor_find_bytes(const uint8_t *haystack, size_t hlen,
                            const uint8_t *needle, size_t nlen, uint8_t key,
                            size_t *out_pos);
uint32_t mekiki_c_scan_byte_classes(const uint8_t *data, size_t len);
void mekiki_c_byte_histogram256(const uint8_t *data, size_t len, uint64_t out_hist[256]);
double mekiki_c_shannon_entropy_bits(const uint8_t *data, size_t len);

/* Invalid input leaves outputs untouched. Variance uses the sample divisor. */
int mekiki_c_vec_moments(const double *xs, size_t len, double *out_mean,
                         double *out_var_sample, double *out_min, double *out_max);
int mekiki_c_zscore_simhash64(const double *xs, size_t len, uint64_t *out_hash);
int mekiki_c_is_linear_ramp(const double *xs, size_t len, double rel_tol);

#ifdef __cplusplus
}
#endif
#endif

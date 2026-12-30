/* End-to-end test of the decrypt half with a mock /dev/pup_update0 oracle.
 * Mock "encryption": XOR 0x5A. The generator pre-XORs every region the real
 * ioctl would decrypt, so a correct run must reproduce the plaintext .dec.
 *
 * modified for 14.23 by MikePinku (pinkythegawd)
 * Based on the original payload work by KernelKatio88, skydoy and OVERDRIVE.
 */
#define INPUT_PUP   "safe.PS5UPDATE.PUP"
#define OUTPUT_ROOT "pup_extracted"
#define DEC_DIR     "."
#define LOG_PATH_USB  "pup1423.log"
#define LOG_PATH_DATA "pup1423_data.log"
#define PUP_DEVICE  "pup_update0.mock"

#define main pup_tool_main
#include "pup_tool.c"
#undef main

static int mock_ioctl(int fd, unsigned long req, void *arg) {
  (void)fd;
  switch (req) {
    case 0xC0104401: /* verify_blsheader */
    case 0xC0184403: /* verify_segment (additional) */
    case 0xC0184404: /* verify_segment (watermark) */
      return 0;
    case 0xC0184402: { /* decrypt_header: first 16 bytes stay plaintext */
      decrypt_header_args *a = (decrypt_header_args *)arg;
      uint8_t *p = (uint8_t *)a->buffer;
      for (size_t i = 16; i < a->length; i++) p[i] ^= 0x5A;
      return 0;
    }
    case 0xC0184405: { /* decrypt_segment */
      decrypt_segment_args *a = (decrypt_segment_args *)arg;
      uint8_t *p = (uint8_t *)a->buffer;
      for (size_t i = 0; i < a->length; i++) p[i] ^= 0x5A;
      return 0;
    }
    case 0xC0284406: { /* decrypt_segment_block (table already decrypted) */
      decrypt_segment_block_args *a = (decrypt_segment_block_args *)arg;
      uint8_t *p = (uint8_t *)a->block_buffer;
      for (size_t i = 0; i < a->block_length; i++) p[i] ^= 0x5A;
      return 0;
    }
    default:
      return -1;
  }
}

int main(void) {
  mock_ioctl_hook = mock_ioctl;
  return pup_tool_main(0, NULL);
}

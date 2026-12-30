/* modified for 14.23 by MikePinku (pinkythegawd)
 * Based on the original payload work by KernelKatio88, skydoy and OVERDRIVE.
 */
#define main pup_tool_main
#include "pup_tool.c"
#undef main

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  log_fd_usb = -1;
  log_fd_data = -1;
  return extract_pup(argv[1], argv[2]);
}

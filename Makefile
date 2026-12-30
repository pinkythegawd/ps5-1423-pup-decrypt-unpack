# PS5 14.23 PUP decrypt + unpack (single payload), incl. kernel-only mode
#
# modified for 14.23 by MikePinku (pinkythegawd)
# Based on the original payload work by KernelKatio88, skydoy and OVERDRIVE.
#
#   export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
#   export PS5_HOST=<IP of your PS5>
#   export PS5_PORT=9021
#   make            # build pup1423_decrypt_unpack.elf + kernel1423_decrypt.elf
#   make kernel     # build only kernel1423_decrypt.elf (kernel.bin only)
#   make test       # send the full payload to elfldr/etaHEN
#   make test-kernel # send the kernel-only payload to elfldr/etaHEN
#
# SDK: https://github.com/ps5-payload-dev/sdk

PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF           := pup1423_decrypt_unpack.elf
KERNEL_ELF    := kernel1423_decrypt.elf
SRCS          := pup_tool.c
CFLAGS        := -Wall -Werror -g
KERNEL_CFLAGS := $(CFLAGS) -DKERNEL_ONLY=1

all: $(ELF) $(KERNEL_ELF)

$(ELF): $(SRCS) inflate.h self_decrypt.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

$(KERNEL_ELF): $(SRCS) inflate.h self_decrypt.h kernel_only.h
	$(CC) $(KERNEL_CFLAGS) -o $@ $(SRCS)

kernel: $(KERNEL_ELF)

clean:
	rm -f $(ELF) $(KERNEL_ELF)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)

test-kernel: $(KERNEL_ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(KERNEL_ELF)

# Alkove noise suppression plugin. Build the C library first with unwinding panics
# (the release profile aborts, which would kill rtpengine):
#   cd $ALKOVE_DIR && cargo build --profile python -p alkove-ios
# then: make ALKOVE_DIR=/path/to/alkove     -> alkove.so
ALKOVE_DIR ?= $(error set ALKOVE_DIR to the Alkove source tree)
ALKOVE_LIB ?= $(ALKOVE_DIR)/target/python/libalkove.a

alkove.so: alkove.c ../ns_plugin.h $(ALKOVE_LIB)
	$(CC) -g -O2 -Wall -Wextra -fPIC -shared -I$(ALKOVE_DIR)/ios/ffi/include -o $@ alkove.c \
		$(ALKOVE_LIB) -lm -ldl -lpthread

clean:
	rm -f alkove.so

.PHONY: clean

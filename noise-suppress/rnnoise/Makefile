# RNNoise noise suppression plugin. Build RNNoise first as a static library with PIC:
#   cd $RNNOISE_DIR && ./autogen.sh && ./configure --enable-static --disable-shared CFLAGS="-O3 -fPIC" && make
# then: make RNNOISE_DIR=/path/to/rnnoise     -> rnnoise.so
RNNOISE_DIR ?= $(error set RNNOISE_DIR to the RNNoise source tree)
RNNOISE_LIB ?= $(RNNOISE_DIR)/.libs/librnnoise.a

rnnoise.so: rnnoise.c ../ns_plugin.h $(RNNOISE_LIB)
	$(CC) -g -O2 -Wall -Wextra -fPIC -shared -I$(RNNOISE_DIR)/include -o $@ rnnoise.c $(RNNOISE_LIB) -lm

clean:
	rm -f rnnoise.so

.PHONY: clean

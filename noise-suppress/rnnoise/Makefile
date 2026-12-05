# Copyright (C) 2026 Protocol Hermit <protocolhermit@gmail.com>
#
# This file is part of rtpengine.
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU General Public License as published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License along with this program. If not,
# see <https://www.gnu.org/licenses/>.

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

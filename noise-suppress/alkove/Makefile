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

# Alkove noise suppression plugin. Build the C library first with unwinding panics
# (the release profile aborts, which would kill rtpengine):
#   cd $ALKOVE_DIR && cargo build --profile python -p alkove-ios
# then: make ALKOVE_DIR=/path/to/alkove     -> alkove.so
ALKOVE_DIR ?= $(error set ALKOVE_DIR to the Alkove source tree)
ALKOVE_LIB ?= $(ALKOVE_DIR)/target/python/libalkove.a

alkove.so: alkove.c ../ns_plugin.h $(ALKOVE_LIB)
	$(CC) -g -O2 -Wall -Wextra -fPIC -shared -I$(ALKOVE_DIR)/ios/ffi/include -o $@ alkove.c \
		$(ALKOVE_LIB) -lm -ldl -lpthread

enroll: enroll.c $(ALKOVE_LIB)
	$(CC) -g -O2 -Wall -Wextra -I$(ALKOVE_DIR)/ios/ffi/include -o $@ enroll.c $(ALKOVE_LIB) -lm -ldl -lpthread

clean:
	rm -f alkove.so enroll

.PHONY: clean

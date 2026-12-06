#!/bin/sh
# Builds the DogC <-> NAS simulation on the PC (Linux, g++).
#   ./build.sh            then   ./nas_sim         (all scenarios)
#                                ./nas_sim -v NAME (one, with details)
# NAS_SRC: QuasiOS's src folder (default: the sibling project QuasiOS).
set -e
cd "$(dirname "$0")"
NAS_SRC="${NAS_SRC:-../../../QuasiOS/src}"
[ -f "$NAS_SRC/nas_espnow.h" ] || { echo "NAS source not found: $NAS_SRC (set NAS_SRC)"; exit 1; }
cmp -s "$NAS_SRC/nas_link_proto.h" ../../include/core/nas_link_proto.h ||
    echo "WARNING: nas_link_proto.h differs between DogC and the NAS"
mkdir -p gen
# The real pieces of nas_devices.h used by nas_espnow.h (devices, their mailbox)
awk '/^struct Dev \{/,/^\};/' "$NAS_SRC/nas_devices.h" > gen/dev_struct.h
awk '/^static bool nameOk/{p=1} /^\/\/ After a pairing/{p=0} p' "$NAS_SRC/nas_devices.h" > gen/dev_funcs.h
awk '/^\/\/ ---------- commands and questions for the boards/{p=1} /^\/\/ Called by the QuasiOS loop/{p=0} p' "$NAS_SRC/nas_devices.h" > gen/dev_mail.h
[ -s gen/dev_struct.h ] && [ -s gen/dev_funcs.h ] && [ -s gen/dev_mail.h ] || { echo "nas_devices.h changed: update build.sh"; exit 1; }
# libcrypto from the system (its headers are not needed: mock/mbedtls declares the calls)
CRYPTO=$(ls /usr/lib/x86_64-linux-gnu/libcrypto.so* /usr/lib/libcrypto.so* 2>/dev/null | head -1)
[ -n "$CRYPTO" ] || { echo "libcrypto (OpenSSL) not found"; exit 1; }
CXX="${CXX:-g++} -std=gnu++17 -O1 -g -Wall -Wno-unused-function -Wno-unused-variable -Imock"
$CXX -DSIM_DOG -Imock_dog -I../../include -c dog_side.cpp -o gen/dog_side.o
$CXX -DSIM_NAS -I. -I"$NAS_SRC" -c nas_side.cpp -o gen/nas_side.o
$CXX -Imock_dog -I../../include -c sim.cpp -o gen/sim.o
$CXX gen/dog_side.o gen/nas_side.o gen/sim.o "$CRYPTO" -o nas_sim
echo "built ./nas_sim"

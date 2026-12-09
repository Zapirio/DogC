#!/bin/sh
# Builds the UPnP check simulation on the PC (Linux, g++): the real upnp_watch.cpp
# against fake routers. Shares the Arduino/FS stand-ins with ../nas_sim.
set -e
cd "$(dirname "$0")"
CXX="${CXX:-g++} -std=gnu++17 -O1 -g -Wall -Wno-unused-function -Wno-unused-variable -Imock -I../nas_sim/mock -I../../include"
mkdir -p gen
$CXX -c ../../src/monitor/upnp_watch.cpp -o gen/upnp_watch.o
$CXX -c sim.cpp -o gen/sim.o
$CXX -c mock/probe_gate_stub.cpp -o gen/probe_gate_stub.o
$CXX gen/upnp_watch.o gen/sim.o gen/probe_gate_stub.o -o upnp_sim
$CXX -c ../../src/monitor/lan_watch.cpp -o gen/lan_watch.o
$CXX -c lan_sim.cpp -o gen/lan_sim.o
$CXX gen/lan_watch.o gen/lan_sim.o gen/probe_gate_stub.o -o lan_sim
$CXX -c ../../src/monitor/dhcp_watch.cpp -o gen/dhcp_watch.o
$CXX -c dhcp_sim.cpp -o gen/dhcp_sim.o
$CXX gen/dhcp_watch.o gen/dhcp_sim.o -o dhcp_sim
echo "built ./upnp_sim ./lan_sim ./dhcp_sim"

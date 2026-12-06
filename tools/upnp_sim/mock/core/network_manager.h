#pragma once
extern bool simUp;
struct SimNet { bool isUplinkConnected() { return simUp; } };
extern SimNet NetManager;

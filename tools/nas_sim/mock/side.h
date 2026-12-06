// Each board gets its own radio and Wi-Fi: dog_esp_now_send, nas_esp_now_send...
#pragma once
#if defined(SIM_DOG)
  #define SIM_SIDE(x) dog_##x
#elif defined(SIM_NAS)
  #define SIM_SIDE(x) nas_##x
#else
  #define SIM_SIDE(x) x
#endif

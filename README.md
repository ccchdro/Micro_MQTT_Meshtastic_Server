# Micro_MQTT_Meshtastic_Server
Micro MQTT ESP8622 and ESP32 Private Server for Meshtastic Network

The code is for the Arduino IDE, you simply need to copy it. It is compatible with a wide range of boards, such as NodeMCU and ESP32 Developer Kits.
I am not an expert programmer, this code was developed with the help of AI. 
It is ideal for networks that include nodes in hard-to-reach areas with no signal. The power consumption is very low, and this simple solution is easy to deploy. 
It works very well, but if anyone with more programming expertise would like to further develop it, they are more than welcome to do so.

GroundStudio CARBON V3 (ESP32-PICO-V3-02, ESP32 Dev Module, CH340C USB-serial)

Select ESP32 Dev Module under Tools > Board > ESP32 Arduino in the Arduino IDE. GroundStudio does not maintain a separate custom board definition for the Carbon V3; instead, their official setup guide on ArduShop specifies using the generic ESP32 Dev Module profile.

Recommended Tools Menu Settings

Once ESP32 Dev Module is selected, configure these options under the Tools menu to match the Carbon V3's ESP32-PICO-V3-02 hardware:
• Board: ESP32 Dev Module
• Flash Size: 8MB (64Mb) (matches the 8 MB SPI Flash on the Carbon V3)
• PSRAM: Enabled (enables the 2 MB SPI PSRAM)
• Partition Scheme: 8M with spiffs (3MB APP/1.5MB SPIFFS) (or Default 4MB with spiffs if you don't need extra flash space)
• Upload Speed: 921600 (drop to 460800 or 115200 if the CH340C USB chip fails to sync during upload)
• Port: Select the COM / serial port assigned to the CH340C USB-to-serial converter.

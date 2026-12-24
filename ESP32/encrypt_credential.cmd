@echo off
setlocal
cd /d "%~dp0"
echo ============================================
echo  AES-128 credential encryptor (ESP32)
echo  Key: MeshtasticAES16!  (must match AES_KEY in ESP32.ino)
echo ============================================
echo.
echo Fields in ESP32.ino:
echo   ENC_WIFI_SSID      - WiFi SSID
echo   ENC_WIFI_PASSWORD  - WiFi password
echo   ENC_MQTT_USER      - MQTT username
echo   ENC_MQTT_PASS      - MQTT password
echo   ENC_TELNET_PASS    - Telnet password (empty = disabled)
echo.
python "%~dp0encrypt_credential.py"
echo.
echo Copy the array above into the matching ENC_* variable in ESP32.ino, then recompile.
echo.
pause

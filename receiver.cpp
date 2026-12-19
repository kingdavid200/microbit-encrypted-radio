/*
The MIT License (MIT)

Copyright (c) 2025 Chukwuebuka David Harris, Jacob Eaton, and Hemal Karmakar

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

*/


#include "MicroBit.h"
#include "encryption_utility.h"
#include <string.h>
#include <stdio.h>

MicroBit uBit;

#define PIN_CAR_RED   uBit.io.P0
#define PIN_CAR_AMBER uBit.io.P1
#define PIN_CAR_GREEN uBit.io.P2

// Shared secret: must be identical on sender and receiver. Set your own before flashing.
const char SECRET[] = "CHANGE_ME_SHARED_SECRET";

const char CMD_A[]       = "CMD_TRAFFIC_A";
const char CMD_RED_OK[]  = "CMD_RED_OK";
const char CMD_DONE[]    = "CMD_DONE";
const char CMD_B[]       = "CMD_BUTTON_B";
const char CMD_AB[]      = "CMD_BUTTON_AB";
const char CMD_ALARM_CONFIRMED[] = "CMD_ALARM_OK";
const char CMD_HELLO_CUTU[]      = "CMD_CUTU";
const char CMD_MALBRO_REPLY[]    = "CMD_MALBRO";

// shared crypto material
static uint8_t g_salt[16];
static uint8_t g_iv[16];
static uint8_t g_dpk[32];
static bool keys_ready = false;
static bool handshake = false;
static bool processing = false;

void printLine(const char *s) {
    uBit.serial.send(s);
    uBit.serial.send("\r\n");
}

void print_hex(const char *label, const uint8_t *buf, int len) {
    uBit.serial.send(label);
    uBit.serial.send(": ");
    for (int i = 0; i < len; i++) {
        char b[4];
        sprintf(b, "%02X", buf[i]);
        uBit.serial.send(b);
        if (i < len - 1) uBit.serial.send(" ");
    }
    uBit.serial.send("\r\n");
}

void set_lights(int r, int a, int g) {
    PIN_CAR_RED.setDigitalValue(r);
    PIN_CAR_AMBER.setDigitalValue(a);
    PIN_CAR_GREEN.setDigitalValue(g);
}

void send_encrypted_command(const char *cmd_str) {
    if (!handshake) {
        printLine("RECEIVER: handshake not complete, cannot send");
        return;
    }

    uint8_t buffer[16];
    memset(buffer, 0, 16);
    strncpy((char*)buffer, cmd_str, 16);

    uint8_t iv_local[16];
    memcpy(iv_local, g_iv, 16);

    uBit.serial.send("RECEIVER: encrypting command to sender: ");
    uBit.serial.send(cmd_str);
    uBit.serial.send("\r\n");

    aes_encrypt_packet(buffer, 16, g_dpk, iv_local);
    
    // Update IV after encryption
    memcpy(g_iv, iv_local, 16);

    PacketBuffer msg(16);
    memcpy(msg.getBytes(), buffer, 16);

    uBit.radio.datagram.send(msg);

    printLine("RECEIVER: encrypted command sent to sender");
}

void runTrafficSequenceA() {
    if (processing) {
        printLine("RECEIVER: sequence already running, CMD_A ignored");
        return;
    }
    processing = true;

    printLine("RECEIVER: running traffic sequence for CMD_A");
    uBit.display.scroll("CAR");

    // GREEN -> AMBER -> RED
    set_lights(0, 0, 1);
    uBit.sleep(2000);

    set_lights(0, 1, 0);
    uBit.sleep(2000);

    set_lights(1, 0, 0);

    // 20 second countdown on RED
    for (int j = 20; j > 0; j--) {
        if (j < 10) {
            uBit.display.print(j);
        } else {
            uBit.display.print(j / 10);
        }
        uBit.sleep(1000);
    }

    printLine("RECEIVER: traffic is RED, sending CMD_RED_OK to sender");
    uBit.display.clear();
    send_encrypted_command(CMD_RED_OK);

    // Wait for sender to finish crossing (will receive CMD_DONE)
    printLine("RECEIVER: waiting for crossing to complete...");
}

void handleCrossingDone() {
    printLine("RECEIVER: crossing complete, changing lights back to GREEN");
    
    // RED -> RED+AMBER -> GREEN
    set_lights(1, 1, 0);
    uBit.sleep(2000);
    
    set_lights(0, 0, 1);
    uBit.display.print(":)");
    
    printLine("RECEIVER: traffic sequence finished");
    processing = false;
}

void handleAlarm() {
    printLine("RECEIVER: alarm received!");
    
    // Turn off all lights first
    set_lights(0, 0, 0);
    uBit.display.scroll("sent");
    
    // Flash red LED three times
    for (int i = 0; i < 3; i++) {
        PIN_CAR_RED.setDigitalValue(1);
        uBit.sleep(200);
        PIN_CAR_RED.setDigitalValue(0);
        uBit.sleep(150);
    }
    
    // Wait 5 seconds before sending confirmation
    printLine("RECEIVER: waiting 5 seconds before confirmation...");
    uBit.sleep(5000);
    
    // Send confirmation back
    printLine("RECEIVER: sending alarm confirmation");
    send_encrypted_command(CMD_ALARM_CONFIRMED);
    
    // Restore to default green state
    set_lights(0, 0, 1);
    uBit.display.print(":)");
}

void cutu_blink_green() {
    for (int i = 0; i < 3; i++) {
        PIN_CAR_GREEN.setDigitalValue(1);
        uBit.sleep(200);
        PIN_CAR_GREEN.setDigitalValue(0);
        uBit.sleep(200);
    }
}

void onData(MicroBitEvent) {
    PacketBuffer packet = uBit.radio.datagram.recv();
    int len = packet.length();
    uint8_t *data = packet.getBytes();

    // REMOVED: uBit.display.image.setPixelValue(4, 4, 255);

    // Handle key exchange packet (32 bytes) - only process once
    if (len == 32 && !keys_ready) {
        printLine("RECEIVER: got 32-byte key packet from sender");

        memcpy(g_salt, data, 16);
        memcpy(g_iv, data + 16, 16);
        key_derivation(SECRET, g_salt, g_dpk);

        print_hex("SALT", g_salt, 16);
        print_hex("IV  ", g_iv, 16);

        uBit.serial.send("DPK (first 8 bytes): ");
        for (int i = 0; i < 8; i++) {
            char b[4];
            sprintf(b, "%02X", g_dpk[i]);
            uBit.serial.send(b);
            if (i < 7) uBit.serial.send(" ");
        }
        uBit.serial.send("\r\n");

        keys_ready = true;
        // REMOVED: uBit.display.image.setPixelValue(0, 0, 255);
        printLine("RECEIVER: keys derived and ready");
        return;
    }

    // Ignore duplicate key packets
    if (len == 32 && keys_ready) {
        printLine("RECEIVER: ignoring duplicate key packet");
        return;
    }

    // Handle challenge packet (16 bytes, encrypted)
    if (len == 16 && keys_ready && !handshake) {
        printLine("RECEIVER: got 16-byte challenge, decrypting...");

        uint8_t msg[16];
        memcpy(msg, data, 16);

        uint8_t iv_local[16];
        memcpy(iv_local, g_iv, 16);

        aes_decrypt_packet(msg, 16, g_dpk, iv_local);
        
        // Update IV after decryption
        memcpy(g_iv, iv_local, 16);

        char challenge[5];
        memcpy(challenge, msg, 4);
        challenge[4] = '\0';

        uBit.serial.send("RECEIVER: decrypted challenge: ");
        uBit.serial.send(challenge);
        uBit.serial.send("\r\n");

        // Reverse the challenge
        char response[5];
        for (int i = 0; i < 4; i++) {
            response[i] = challenge[3 - i];
        }
        response[4] = '\0';

        uBit.serial.send("RECEIVER: sending plaintext response: ");
        uBit.serial.send(response);
        uBit.serial.send("\r\n");

        // Send reversed word as plaintext (4 bytes)
        PacketBuffer resp(4);
        memcpy(resp.getBytes(), response, 4);
        
        uBit.radio.datagram.send(resp);

        handshake = true;
        uBit.display.print("K");
        printLine("RECEIVER: handshake complete, ready for commands");
        return;
    }

    // Handle encrypted commands (after handshake)
    if (len == 16 && handshake) {
        // REMOVED: uBit.display.image.setPixelValue(4, 0, 255);

        uint8_t msg[16];
        memcpy(msg, data, 16);

        uint8_t iv_local[16];
        memcpy(iv_local, g_iv, 16);

        printLine("RECEIVER: got 16-byte encrypted command, decrypting...");
        aes_decrypt_packet(msg, 16, g_dpk, iv_local);
        
        // Update IV after decryption
        memcpy(g_iv, iv_local, 16);

        print_hex("PLAINTEXT bytes", msg, 16);

        char plain[17];
        memcpy(plain, msg, 16);
        plain[16] = '\0';

        uBit.serial.send("PLAINTEXT string: '");
        uBit.serial.send(plain);
        uBit.serial.send("'\r\n");

        // Compare only the actual command length to avoid padding issues
        if (strncmp(plain, CMD_A, strlen(CMD_A)) == 0 && !processing) {
            runTrafficSequenceA();
        } else if (strncmp(plain, CMD_DONE, strlen(CMD_DONE)) == 0 && processing) {
            handleCrossingDone();
        } else if (strncmp(plain, CMD_B, strlen(CMD_B)) == 0) {
            handleAlarm();
        } else if (strncmp(plain, CMD_AB, strlen(CMD_AB)) == 0) {
            printLine("RECEIVER: CMD_BUTTON_AB received");
            uBit.display.scroll("AB");
        }
        else if (strncmp(plain, CMD_HELLO_CUTU, strlen(CMD_HELLO_CUTU)) == 0) {
             printLine("RECEIVER: CMD_HELLO_CUTU received");
            cutu_blink_green();
            send_encrypted_command(CMD_MALBRO_REPLY);
        }
         else {
            char debugmsg[64];
            sprintf(debugmsg, "RECEIVER: unknown command (len=%d), ignoring", strlen(plain));
            printLine(debugmsg);
            uBit.display.print("?");
        }

        return;
    }

    char buf[48];
    sprintf(buf, "RECEIVER: unexpected packet length %d", len);
    printLine(buf);
}

int main() {
    uBit.init();
    uBit.serial.setBaud(115200);
    uBit.audio.setSpeakerEnabled(false);
    uBit.radio.enable();
    uBit.radio.setGroup(69);

    set_lights(0, 0, 1);
    uBit.display.print(":)");

    printLine("RECEIVER: booted");
    printLine("Sure Thing...I'm Waiting for SALT/IV key packet...");

    uBit.messageBus.listen(MICROBIT_ID_RADIO, MICROBIT_RADIO_EVT_DATAGRAM, onData);

    release_fiber();
}

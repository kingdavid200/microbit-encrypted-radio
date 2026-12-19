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
#include <stdlib.h>
#include <stdio.h>

MicroBit uBit;

#define PIN_RED     uBit.io.P0
#define PIN_GREEN   uBit.io.P1
#define PIN_BUZZER  uBit.io.P2

// Shared secret: must be identical on sender and receiver. Set your own before flashing.
const char SECRET[] = "CHANGE_ME_SHARED_SECRET";

const char CMD_A[]               = "CMD_TRAFFIC_A";
const char CMD_B[]               = "CMD_BUTTON_B";   
const char CMD_AB[]              = "CMD_BUTTON_AB";  
const char CMD_RED_OK[]          = "CMD_RED_OK";     // Traffic is RED, start crossing
const char CMD_DONE[]            = "CMD_DONE";       // Crossing finished
const char CMD_ALARM_CONFIRMED[] = "CMD_ALARM_OK";

// new CUTU / MALBRO commands from main.cpp
const char CMD_HELLO_CUTU[]      = "CMD_CUTU";
const char CMD_MALBRO_REPLY[]    = "CMD_MALBRO";

// crypto material
static uint8_t g_salt[16];
static uint8_t g_iv[16];
static uint8_t g_dpk[32];
static bool keys_ready = false;
static bool handshake = false;

// challenge-response
static char challenge[5]; // 4 letters + null terminator
static int retry_count = 0;
static const int MAX_RETRIES = 5;

// pedestrian crossing state
static bool waiting_for_red = false;
static bool crossing_active = false;

void printLine(const char *s) {
    uBit.serial.send(s);
    uBit.serial.send("\r\n");
}

void generate_challenge() {
    for (int i = 0; i < 4; i++) {
        challenge[i] = 'A' + (rand() % 26);
    }
    challenge[4] = '\0';
    
    uBit.serial.send("SENDER: generated challenge: ");
    uBit.serial.send(challenge);
    uBit.serial.send("\r\n");
}

void perform_key_exchange() {
    printLine("SENDER: starting key exchange");

    srand(uBit.random(0x7FFFFFFF));

    generate_salt(g_salt, 16);
    generate_salt(g_iv, 16);
    key_derivation(SECRET, g_salt, g_dpk);

    uBit.serial.send("SALT: ");
    for (int i = 0; i < 16; i++) {
        char buf[4];
        sprintf(buf, "%02X", g_salt[i]);
        uBit.serial.send(buf);
        if (i < 15) uBit.serial.send(" ");
    }
    uBit.serial.send("\r\n");

    uBit.serial.send("IV  : ");
    for (int i = 0; i < 16; i++) {
        char buf[4];
        sprintf(buf, "%02X", g_iv[i]);
        uBit.serial.send(buf);
        if (i < 15) uBit.serial.send(" ");
    }
    uBit.serial.send("\r\n");

    uBit.serial.send("DPK (first 8 bytes): ");
    for (int i = 0; i < 8; i++) {
        char buf[4];
        sprintf(buf, "%02X", g_dpk[i]);
        uBit.serial.send(buf);
        if (i < 7) uBit.serial.send(" ");
    }
    uBit.serial.send("\r\n");

    PacketBuffer keyPacket(32);
    memcpy(keyPacket.getBytes(), g_salt, 16);
    memcpy(keyPacket.getBytes() + 16, g_iv, 16);

    printLine("SENDER: broadcasting SALT||IV");
    uBit.radio.datagram.send(keyPacket);

    keys_ready = true;
    printLine("SENDER: key exchange finished");
}

void send_challenge() {
    if (!keys_ready) {
        printLine("SENDER: keys not ready, cannot send challenge");
        return;
    }

    uint8_t buffer[16];
    memset(buffer, 0, 16);
    strncpy((char*)buffer, challenge, 4);

    uint8_t iv_local[16];
    memcpy(iv_local, g_iv, 16);

    uBit.serial.send("SENDER: encrypting challenge (attempt ");
    char buf[8];
    sprintf(buf, "%d", retry_count + 1);
    uBit.serial.send(buf);
    uBit.serial.send("/");
    sprintf(buf, "%d", MAX_RETRIES);
    uBit.serial.send(buf);
    uBit.serial.send(")\r\n");

    aes_encrypt_packet(buffer, 16, g_dpk, iv_local);
    
    memcpy(g_iv, iv_local, 16);

    PacketBuffer msg(16);
    memcpy(msg.getBytes(), buffer, 16);

    uBit.radio.datagram.send(msg);

    printLine("SENDER: encrypted challenge sent");
    retry_count++;
}

void send_encrypted_command(const char *cmd_str) {
    if (!handshake) {
        printLine("SENDER: handshake not complete, cannot send command");
        return;
    }

    uint8_t buffer[16];
    memset(buffer, 0, 16);
    strncpy((char*)buffer, cmd_str, 16);

    uint8_t iv_local[16];
    memcpy(iv_local, g_iv, 16);

    uBit.serial.send("SENDER: encrypting command: ");
    uBit.serial.send(cmd_str);
    uBit.serial.send("\r\n");

    aes_encrypt_packet(buffer, 16, g_dpk, iv_local);
    
    memcpy(g_iv, iv_local, 16);

    PacketBuffer msg(16);
    memcpy(msg.getBytes(), buffer, 16);

    uBit.radio.datagram.send(msg);

    printLine("SENDER: encrypted command sent");
    uBit.display.print("C");
}

void onData(MicroBitEvent) {
    PacketBuffer packet = uBit.radio.datagram.recv();
    int len = packet.length();
    uint8_t *data = packet.getBytes();

    // Handle challenge response (plaintext 4 bytes)
    if (len == 4 && keys_ready && !handshake) {
        char response[5];
        memcpy(response, data, 4);
        response[4] = '\0';

        uBit.serial.send("SENDER: got plaintext response: ");
        uBit.serial.send(response);
        uBit.serial.send("\r\n");

        char expected[5];
        for (int i = 0; i < 4; i++) {
            expected[i] = challenge[3 - i];
        }
        expected[4] = '\0';

        uBit.serial.send("SENDER: expected response: ");
        uBit.serial.send(expected);
        uBit.serial.send("\r\n");

        if (strcmp(response, expected) == 0) {
            printLine("SENDER: HANDSHAKE SUCCESS!");
            handshake = true;
            uBit.display.print("K");
            printLine("SENDER: ready for button commands");
        } else {
            printLine("SENDER: wrong response, will retry...");
        }
        return;
    }

    // Handle encrypted command responses (after handshake)
    if (len == 16 && handshake) {
        uint8_t msg[16];
        memcpy(msg, data, 16);

        uint8_t iv_local[16];
        memcpy(iv_local, g_iv, 16);

        printLine("SENDER: got 16-byte encrypted packet from traffic, decrypting...");
        aes_decrypt_packet(msg, 16, g_dpk, iv_local);
        
        memcpy(g_iv, iv_local, 16);

        char plain[17];
        memcpy(plain, msg, 16);
        plain[16] = '\0';

        uBit.serial.send("SENDER: plaintext from traffic: '");
        uBit.serial.send(plain);
        uBit.serial.send("'\r\n");

        // Traffic is RED, start crossing
        if (strncmp(plain, CMD_RED_OK, strlen(CMD_RED_OK)) == 0) {
            printLine("SENDER: received CMD_RED_OK -> traffic is RED, start crossing");

            waiting_for_red = false;
            crossing_active = true;
            
            PIN_RED.setDigitalValue(0);
            PIN_GREEN.setDigitalValue(1);
            PIN_BUZZER.setAnalogPeriodUs(2000);
            PIN_BUZZER.setAnalogValue(512);
            
            uBit.display.scroll("GO");
            
            for (int i = 15; i > 0; i--) {
                uBit.display.print(i);
                
                if (i % 2 == 0) {
                    PIN_BUZZER.setAnalogValue(512);
                } else {
                    PIN_BUZZER.setAnalogValue(0);
                }
                
                uBit.sleep(1000);
            }
            
            printLine("SENDER: crossing time up, sending CMD_DONE");
            crossing_active = false;
            PIN_BUZZER.setAnalogValue(0);
            PIN_GREEN.setDigitalValue(0);
            PIN_RED.setDigitalValue(1);
            
            send_encrypted_command(CMD_DONE);
            uBit.display.print(":)");
        }
        // Alarm confirmation received
        else if (strncmp(plain, CMD_ALARM_CONFIRMED, strlen(CMD_ALARM_CONFIRMED)) == 0) {
            printLine("SENDER: alarm confirmed from receiver!");
            
            PIN_RED.setDigitalValue(0);
            PIN_GREEN.setDigitalValue(0);
            
            uBit.display.scroll("Confirmed");
            
            PIN_GREEN.setDigitalValue(1);
            uBit.sleep(200);
            PIN_GREEN.setDigitalValue(0);
            uBit.sleep(150);
            
            PIN_RED.setDigitalValue(1);
            uBit.display.print(":)");
        }
        // MALBRO reply from receiver - PLAY VICTORY TONE
        else if (strncmp(plain, CMD_MALBRO_REPLY, strlen(CMD_MALBRO_REPLY)) == 0) {
            printLine("SENDER: received CMD_MALBRO_REPLY");
            uBit.display.scroll("MALBRO");
            
            // Play a simple victory melody
            PIN_BUZZER.setAnalogPeriodUs(1000); // Higher pitch
            PIN_BUZZER.setAnalogValue(512);
            uBit.sleep(200);
            PIN_BUZZER.setAnalogPeriodUs(800);
            uBit.sleep(200);
            PIN_BUZZER.setAnalogPeriodUs(600);
            uBit.sleep(400);
            PIN_BUZZER.setAnalogValue(0);
            
            uBit.display.scroll("SUCCESS");
        }
    }
}

int main() {
    uBit.init();
    uBit.serial.setBaud(115200);
    uBit.audio.setSpeakerEnabled(false);
    uBit.radio.enable();
    uBit.radio.setGroup(69);

    PIN_RED.setDigitalValue(1);
    PIN_GREEN.setDigitalValue(0);
    PIN_BUZZER.setAnalogValue(0);

    uBit.display.print(":)");

    printLine("SENDER: booted");
    printLine("Welcome, Lets Get Setup Shall We?...");

    uBit.messageBus.listen(MICROBIT_ID_RADIO, MICROBIT_RADIO_EVT_DATAGRAM, onData);

    uBit.sleep(3000);
    
    perform_key_exchange();
    uBit.sleep(1000);

    generate_challenge();
    send_challenge();

    int wait_ticks = 0;
    while (!handshake && retry_count < MAX_RETRIES) {
        uBit.sleep(100);
        wait_ticks++;
        
        if (wait_ticks >= 20) {
            if (retry_count < MAX_RETRIES) {
                send_challenge();
                wait_ticks = 0;
            }
        }
    }

    if (!handshake) {
        printLine("SENDER: HANDSHAKE FAILED after 5 retries");
        uBit.display.scroll("ERR");
        while(true) {
            uBit.sleep(1000);
        }
    }

    printLine("SENDER: system ready");

    while (true) {
        bool a = uBit.buttonA.isPressed();
        bool b = uBit.buttonB.isPressed();

        if (a && b && !crossing_active && !waiting_for_red) {
            printLine("SENDER: Buttons A+B pressed -> send CUTU");
            uBit.display.scroll("TX CUTU");
            send_encrypted_command(CMD_HELLO_CUTU);

            while (uBit.buttonA.isPressed() || uBit.buttonB.isPressed()) {
                uBit.sleep(50);
            }
        }
        else if (a && !crossing_active && !waiting_for_red) {
            printLine("SENDER: Button A pressed -> request crossing");
            uBit.display.scroll("WAIT");
            send_encrypted_command(CMD_A);
            waiting_for_red = true;
            
            printLine("SENDER: waiting 5 seconds for traffic to process...");
            uBit.sleep(5000);
            
            while (uBit.buttonA.isPressed()) uBit.sleep(50);
        }
        else if (b && !crossing_active && !waiting_for_red) {
            printLine("SENDER: Button B pressed -> send alarm");
            
            PIN_RED.setDigitalValue(0);
            PIN_GREEN.setDigitalValue(0);
            
            uBit.display.scroll("Sent");
            send_encrypted_command(CMD_B);
            while (uBit.buttonB.isPressed()) {
                uBit.sleep(50);
            }
        }

        uBit.sleep(100);
    }

    release_fiber();
}

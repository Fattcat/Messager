# Messager
## Offline Bidirectional LoRa Messaging with Store-and-Forward Repeater (ESP32 + E220-900T22D)

An offline 868 MHz LoRa messaging system for **ESP32 / ESP32-S3** and **Ebyte E220-900T22D** UART LoRa modules targeting ranges around **3 km** in suitable terrain/antenna setups.

## Key Features

- **Bidirectional Nodes (`A` and `B`):** Both endpoints can send and receive messages using the same firmware (`RUN_AS_NODE_A = true` or `false`).
- **Direct-First Routing with Repeater Fallback:** Each node first sends a direct frame (`DIR`) and waits for a direct `ACK`. If no direct `ACK` arrives within the timeout, it sends via the repeater (`VIA_R`).
- **Store-and-Forward Repeater (`R`):**
  - Queues messages when the destination node is out of range or offline.
  - Sends status updates (`STAT`) and delivery notifications (`NOTIFY`) back to the sender.
  - Retries delivery periodically until acknowledged (`ACK`).
- **SD Card CSV Logging:** Records message lifecycle, retries, deliveries, and rejected frames to `/repeater_log.csv`.
- **Spoofing & Replay Protection:** Every frame is authenticated with a truncated **HMAC-SHA256** tag and protected by a monotonic **sequence counter (`SEQ`)** persisted in ESP32 NVS (`Preferences`).

## Hardware Requirements

- **3x ESP32 or ESP32-S3 development boards** (Node `A`, Repeater `R`, Node `B`)
- **3x Ebyte E220-900T22D (868 MHz, 3.3 V logic)** modules + tuned **868 MHz antennas**
- **1x SPI microSD card module + microSD card** (for Repeater `R`)
- Jumper wires and power supplies (USB / Li-Po / 18650 / solar)

> **Important RF & Hardware Rules**
> - **Never transmit without a connected 868 MHz antenna**, or you can damage the RF output stage.
> - **3.3 V logic:** E220-900T22D uses **3.3 V** logic levels. Do not feed 5 V logic signals directly into its control/data pins without level shifting.
> - **EU 868 MHz compliance:** Respect regional ERP power limits and duty-cycle restrictions.

## Wiring (ESP32 to E220-900T22D)

| E220-900T22D Pin | ESP32 Pin (Example) | Notes |
| :--- | :--- | :--- |
| `VCC` | `3V3` (or `5V` per board power spec) | Logic level is `3.3 V` |
| `GND` | `GND` | Common ground |
| `TXD` | `GPIO16` (`RX2`) | Module TX -> ESP32 RX |
| `RXD` | `GPIO17` (`TX2`) | ESP32 TX -> Module RX |
| `M0` | `GPIO4` | Driven `LOW` in normal mode (`Mode 0`) |
| `M1` | `GPIO5` | Driven `LOW` in normal mode (`Mode 0`) |
| `AUX` | `GPIO18` | `INPUT_PULLUP`; `LOW` while busy, `HIGH` when ready |

### Additional Wiring for Repeater SD Card (SPI)

| SD Module Pin | ESP32 Pin (Example) |
| :--- | :--- |
| `CS` | `GPIO5` (move `PIN_M1` if sharing pin `5`) |
| `SCK` | `GPIO18` (move `PIN_AUX` if sharing pin `18`) |
| `MOSI` | `GPIO23` |
| `MISO` | `GPIO19` |
| `VCC` | `3V3` or `5V` (depending on SD breakout regulator) |
| `GND` | `GND` |

> Check your specific ESP32 / ESP32-S3 pinout so none of your chosen GPIOs conflict with onboard flash, PSRAM, or native USB pins.

## Project Structure

```text
lora_store_forward/
├── lora_auth_protocol.h
├── node_ab/
│   ├── lora_auth_protocol.h
│   └── node_ab.ino
├── repeater_r/
│   ├── lora_auth_protocol.h
│   └── repeater_r.ino
└── README.md

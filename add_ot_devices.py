#!/usr/bin/env python3
"""
Add 50 OT (Operational Technology) devices to the Clarion Lab orchestrator DB.

Uses the orchestrator REST API (GET + POST /api/identities) to append devices
without touching the SQLite DB directly.

Categories (50 total):
  PLCs                  10  (Siemens, Rockwell, Schneider, Mitsubishi, ABB, Beckhoff, WAGO, Pilz)
  HMIs                   8  (Siemens, Rockwell, Schneider, ABB, Beckhoff, Pro-face, GE)
  SCADA / Eng WS         5  (Siemens WinCC, Rockwell FactoryTalk, GE iFIX, OSIsoft PI, Wonderware)
  Historians             3  (OSIsoft PI, Honeywell PHD, GE Proficy)
  DCS Controllers        5  (Honeywell Experion, Emerson DeltaV, ABB 800xA, Yokogawa CENTUM)
  Safety Controllers     4  (Emerson SIS, Honeywell Safety Mgr, HIMA, Pilz)
  Field Devices          8  (Endress+Hauser, Emerson Rosemount, SICK, VEGA, Siemens SITRANS)
  Industrial Gateways    4  (Moxa, HMS Ewon, Red Lion)
  RTUs                   3  (Emerson ROC, ABB RTU560, GE D20MX)

Usage:
    python3 add_ot_devices.py [--url http://192.168.20.95:5000] [--dry-run]
"""

import argparse
import json
import sys
import urllib.request
import urllib.error

ORCHESTRATOR_URL = "http://192.168.20.95:5000"

# 50 OT device identities
# All use auth=mab (MAC Authentication Bypass), department=OT
# MACs use vendor-specific OUIs:
#   Siemens         00:0e:8c
#   Rockwell        00:00:bc
#   Schneider Elec  00:80:f4
#   Mitsubishi      00:00:1e
#   ABB             00:30:11
#   Beckhoff        00:01:05
#   WAGO            00:30:de
#   Pilz            00:0b:d0
#   Pro-face        00:20:d2
#   GE Automation   00:90:d0
#   Dell (servers)  00:14:22
#   Honeywell       00:d0:2d
#   Emerson         00:00:4f
#   Yokogawa        00:01:0e
#   HIMA            00:0b:d3
#   Endress+Hauser  00:0b:f1
#   SICK AG         00:30:91
#   VEGA            00:0b:79
#   Moxa            00:90:e8
#   HMS/Ewon        00:d0:cf
#   Red Lion        00:01:cb

OT_DEVICES = [
    # -------------------------------------------------------------------------
    # PLCs (10)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-line1-siemens-01",
        "department": "OT",
        "manufacturer": "Siemens",
        "description": "Siemens S7-1500 PLC - Production Line 1",
        "mac": "00:0e:8c:10:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/line1/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-line2-siemens-02",
        "department": "OT",
        "manufacturer": "Siemens",
        "description": "Siemens S7-300 PLC - Production Line 2",
        "mac": "00:0e:8c:10:01:02",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/line2/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-assembly-ab-01",
        "department": "OT",
        "manufacturer": "Rockwell Automation",
        "description": "Rockwell CompactLogix 5370 - Assembly Area A",
        "mac": "00:00:bc:10:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/assembly-a/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-assembly-ab-02",
        "department": "OT",
        "manufacturer": "Rockwell Automation",
        "description": "Rockwell MicroLogix 1100 - Assembly Area B",
        "mac": "00:00:bc:10:02:02",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/assembly-b/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-packaging-schneider-01",
        "department": "OT",
        "manufacturer": "Schneider Electric",
        "description": "Schneider Modicon M340 - Packaging Line",
        "mac": "00:80:f4:10:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/packaging/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-conveyor-mitsubishi-01",
        "department": "OT",
        "manufacturer": "Mitsubishi Electric",
        "description": "Mitsubishi Q-series PLC - Conveyor System",
        "mac": "00:00:1e:10:04:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/conveyor/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-mixing-abb-01",
        "department": "OT",
        "manufacturer": "ABB",
        "description": "ABB AC500 PLC - Mixing Station",
        "mac": "00:30:11:10:05:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/mixing/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-press-beckhoff-01",
        "department": "OT",
        "manufacturer": "Beckhoff",
        "description": "Beckhoff CX2040 Industrial PC PLC - Hydraulic Press",
        "mac": "00:01:05:10:06:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/press/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-weld-wago-01",
        "department": "OT",
        "manufacturer": "WAGO",
        "description": "WAGO PFC200 Controller - Welding Station",
        "mac": "00:30:de:10:07:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/welding/status"],
    },
    {
        "auth": "mab",
        "persona": "PLC",
        "device_name": "plc-safety-pilz-01",
        "department": "OT",
        "manufacturer": "Pilz",
        "description": "Pilz PNOZmulti 2 Safety PLC - Line 1 E-Stop",
        "mac": "00:0b:d0:10:08:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/plc/safety-line1/status"],
    },

    # -------------------------------------------------------------------------
    # HMIs (8)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "HMI",
        "device_name": "hmi-line1-siemens-01",
        "department": "OT",
        "manufacturer": "Siemens",
        "description": "Siemens SIMATIC HMI TP1500 - Line 1 Operator Panel",
        "mac": "00:0e:8c:20:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/hmi/line1"],
    },
    {
        "auth": "mab",
        "persona": "HMI",
        "device_name": "hmi-line2-siemens-02",
        "department": "OT",
        "manufacturer": "Siemens",
        "description": "Siemens SIMATIC HMI KTP900 - Line 2 Operator Panel",
        "mac": "00:0e:8c:20:01:02",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/hmi/line2"],
    },
    {
        "auth": "mab",
        "persona": "HMI",
        "device_name": "hmi-assembly-ab-01",
        "department": "OT",
        "manufacturer": "Rockwell Automation",
        "description": "Rockwell PanelView Plus 7 - Assembly Operator Station",
        "mac": "00:00:bc:20:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/hmi/assembly"],
    },
    {
        "auth": "mab",
        "persona": "HMI",
        "device_name": "hmi-packaging-schneider-01",
        "department": "OT",
        "manufacturer": "Schneider Electric",
        "description": "Schneider Magelis GTO Advanced - Packaging Panel",
        "mac": "00:80:f4:20:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/hmi/packaging"],
    },
    {
        "auth": "mab",
        "persona": "HMI",
        "device_name": "hmi-mixing-abb-01",
        "department": "OT",
        "manufacturer": "ABB",
        "description": "ABB CP600 Panel - Mixing Station Operator Interface",
        "mac": "00:30:11:20:05:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/hmi/mixing"],
    },
    {
        "auth": "mab",
        "persona": "HMI",
        "device_name": "hmi-press-beckhoff-01",
        "department": "OT",
        "manufacturer": "Beckhoff",
        "description": "Beckhoff CP3715 Multi-Touch Panel - Press Control",
        "mac": "00:01:05:20:06:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/hmi/press"],
    },
    {
        "auth": "mab",
        "persona": "HMI",
        "device_name": "hmi-conveyor-proface-01",
        "department": "OT",
        "manufacturer": "Pro-face",
        "description": "Pro-face GP4000 Series HMI - Conveyor Operator Panel",
        "mac": "00:20:d2:20:07:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/hmi/conveyor"],
    },
    {
        "auth": "mab",
        "persona": "HMI",
        "device_name": "hmi-supervisor-ge-01",
        "department": "OT",
        "manufacturer": "GE",
        "description": "GE iFIX Supervisory HMI Workstation - Plant Floor",
        "mac": "00:90:d0:20:08:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/hmi/supervisor"],
    },

    # -------------------------------------------------------------------------
    # SCADA / Engineering Workstations (5)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "SCADA Server",
        "device_name": "scada-server-wincc-01",
        "department": "OT",
        "manufacturer": "Siemens",
        "description": "Siemens WinCC SCADA Server - Plant Operations Center",
        "mac": "00:0e:8c:30:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/scada/wincc"],
    },
    {
        "auth": "mab",
        "persona": "Engineering Workstation",
        "device_name": "eng-ws-factorytalk-01",
        "department": "OT",
        "manufacturer": "Rockwell Automation",
        "description": "Rockwell FactoryTalk View SE Engineering Workstation",
        "mac": "00:00:bc:30:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/scada/factorytalk"],
    },
    {
        "auth": "mab",
        "persona": "Engineering Workstation",
        "device_name": "eng-ws-ifix-ge-01",
        "department": "OT",
        "manufacturer": "GE",
        "description": "GE iFIX SCADA Engineering Workstation",
        "mac": "00:90:d0:30:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/scada/ifix"],
    },
    {
        "auth": "mab",
        "persona": "Engineering Workstation",
        "device_name": "eng-ws-pi-01",
        "department": "OT",
        "manufacturer": "Dell",
        "description": "OSIsoft PI ProcessBook Engineering Workstation",
        "mac": "00:14:22:30:04:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/pi/processbook"],
    },
    {
        "auth": "mab",
        "persona": "SCADA Server",
        "device_name": "scada-server-wonderware-01",
        "department": "OT",
        "manufacturer": "Dell",
        "description": "AVEVA Wonderware InTouch SCADA Server",
        "mac": "00:14:22:30:05:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/scada/wonderware"],
    },

    # -------------------------------------------------------------------------
    # Historians (3)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "Historian",
        "device_name": "historian-pi-server-01",
        "department": "OT",
        "manufacturer": "Dell",
        "description": "OSIsoft PI Data Archive Server - Plant Historian",
        "mac": "00:14:22:40:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/historian/pi"],
    },
    {
        "auth": "mab",
        "persona": "Historian",
        "device_name": "historian-phd-honeywell-01",
        "department": "OT",
        "manufacturer": "Honeywell",
        "description": "Honeywell PHD Process Historian",
        "mac": "00:d0:2d:40:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/historian/phd"],
    },
    {
        "auth": "mab",
        "persona": "Historian",
        "device_name": "historian-proficy-ge-01",
        "department": "OT",
        "manufacturer": "GE",
        "description": "GE Proficy Historian - Operations Data Store",
        "mac": "00:90:d0:40:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/historian/proficy"],
    },

    # -------------------------------------------------------------------------
    # DCS Controllers (5)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "DCS Controller",
        "device_name": "dcs-c300-honeywell-01",
        "department": "OT",
        "manufacturer": "Honeywell",
        "description": "Honeywell Experion PKS C300 DCS Controller - Unit 1",
        "mac": "00:d0:2d:50:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/dcs/honeywell-c300-1"],
    },
    {
        "auth": "mab",
        "persona": "DCS Controller",
        "device_name": "dcs-c200-honeywell-02",
        "department": "OT",
        "manufacturer": "Honeywell",
        "description": "Honeywell Experion PKS C200E DCS Controller - Unit 2",
        "mac": "00:d0:2d:50:01:02",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/dcs/honeywell-c200-2"],
    },
    {
        "auth": "mab",
        "persona": "DCS Controller",
        "device_name": "dcs-deltav-emerson-01",
        "department": "OT",
        "manufacturer": "Emerson",
        "description": "Emerson DeltaV MD Plus Controller - Process Area A",
        "mac": "00:00:4f:50:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/dcs/deltav-a"],
    },
    {
        "auth": "mab",
        "persona": "DCS Controller",
        "device_name": "dcs-800xa-abb-01",
        "department": "OT",
        "manufacturer": "ABB",
        "description": "ABB System 800xA AC800M Controller - Process Area B",
        "mac": "00:30:11:50:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/dcs/abb-800xa"],
    },
    {
        "auth": "mab",
        "persona": "DCS Controller",
        "device_name": "dcs-centum-yokogawa-01",
        "department": "OT",
        "manufacturer": "Yokogawa",
        "description": "Yokogawa CENTUM VP FCS Controller",
        "mac": "00:01:0e:50:04:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/dcs/yokogawa-centum"],
    },

    # -------------------------------------------------------------------------
    # Safety Controllers / SIS (4)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "Safety Controller",
        "device_name": "sis-deltav-emerson-01",
        "department": "OT",
        "manufacturer": "Emerson",
        "description": "Emerson DeltaV SIS Logic Solver - ESD System",
        "mac": "00:00:4f:60:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/sis/deltav-esd"],
    },
    {
        "auth": "mab",
        "persona": "Safety Controller",
        "device_name": "sis-safety-mgr-honeywell-01",
        "department": "OT",
        "manufacturer": "Honeywell",
        "description": "Honeywell Safety Manager SC - SIL2 Process Safety",
        "mac": "00:d0:2d:60:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/sis/honeywell-sm"],
    },
    {
        "auth": "mab",
        "persona": "Safety Controller",
        "device_name": "sis-himatrix-hima-01",
        "department": "OT",
        "manufacturer": "HIMA",
        "description": "HIMA HIMatrix F60 Safety Controller - SIL3 Fire & Gas",
        "mac": "00:0b:d3:60:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/sis/hima-f60"],
    },
    {
        "auth": "mab",
        "persona": "Safety Controller",
        "device_name": "sis-pss4000-pilz-01",
        "department": "OT",
        "manufacturer": "Pilz",
        "description": "Pilz PSS 4000 Safety Controller - Machinery Guarding",
        "mac": "00:0b:d0:60:04:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/sis/pilz-pss4000"],
    },

    # -------------------------------------------------------------------------
    # Field Devices / Smart Instruments (8)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "Field Device",
        "device_name": "field-flow-endress-01",
        "department": "OT",
        "manufacturer": "Endress+Hauser",
        "description": "Endress+Hauser Promag 10W Electromagnetic Flowmeter",
        "mac": "00:0b:f1:70:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/field/flow-em-01"],
    },
    {
        "auth": "mab",
        "persona": "Field Device",
        "device_name": "field-flow-endress-02",
        "department": "OT",
        "manufacturer": "Endress+Hauser",
        "description": "Endress+Hauser Promag 50 Electromagnetic Flowmeter",
        "mac": "00:0b:f1:70:01:02",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/field/flow-em-02"],
    },
    {
        "auth": "mab",
        "persona": "Field Device",
        "device_name": "field-pressure-rosemount-01",
        "department": "OT",
        "manufacturer": "Emerson",
        "description": "Emerson Rosemount 3051 Pressure Transmitter - WirelessHART Gateway",
        "mac": "00:00:4f:70:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/field/pressure-01"],
    },
    {
        "auth": "mab",
        "persona": "Field Device",
        "device_name": "field-valve-fisher-01",
        "department": "OT",
        "manufacturer": "Emerson",
        "description": "Emerson Fisher FIELDVUE DVC6200 Digital Valve Controller",
        "mac": "00:00:4f:70:02:02",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/field/valve-dvc-01"],
    },
    {
        "auth": "mab",
        "persona": "Field Device",
        "device_name": "field-analyzer-siemens-01",
        "department": "OT",
        "manufacturer": "Siemens",
        "description": "Siemens SITRANS CV Gas Analyzer - Emissions Monitoring",
        "mac": "00:0e:8c:70:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/field/analyzer-01"],
    },
    {
        "auth": "mab",
        "persona": "Field Device",
        "device_name": "field-scanner-sick-01",
        "department": "OT",
        "manufacturer": "SICK",
        "description": "SICK S3000 Safety Laser Scanner - Robot Cell Perimeter",
        "mac": "00:30:91:70:04:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/field/scanner-01"],
    },
    {
        "auth": "mab",
        "persona": "Field Device",
        "device_name": "field-level-vega-01",
        "department": "OT",
        "manufacturer": "VEGA",
        "description": "VEGA VEGAPULS 64 Radar Level Sensor - Tank Farm",
        "mac": "00:0b:79:70:05:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/field/level-radar-01"],
    },
    {
        "auth": "mab",
        "persona": "Field Device",
        "device_name": "field-temp-rosemount-02",
        "department": "OT",
        "manufacturer": "Emerson",
        "description": "Emerson Rosemount 248 Temperature Transmitter - Reactor Loop",
        "mac": "00:00:4f:70:06:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/field/temp-01"],
    },

    # -------------------------------------------------------------------------
    # Industrial Gateways / Remote Access (4)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "Industrial Gateway",
        "device_name": "gateway-moxa-plant-01",
        "department": "OT",
        "manufacturer": "Moxa",
        "description": "Moxa EDR-810 Industrial Secure Router - OT/IT DMZ",
        "mac": "00:90:e8:80:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/gateway/moxa-edr810"],
    },
    {
        "auth": "mab",
        "persona": "Industrial Gateway",
        "device_name": "gateway-moxa-serial-01",
        "department": "OT",
        "manufacturer": "Moxa",
        "description": "Moxa NPort 6650 Serial Device Server - Legacy PLC Bridge",
        "mac": "00:90:e8:80:01:02",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/gateway/moxa-nport"],
    },
    {
        "auth": "mab",
        "persona": "Industrial Gateway",
        "device_name": "gateway-ewon-01",
        "department": "OT",
        "manufacturer": "HMS",
        "description": "HMS Ewon Flexy 205 Industrial VPN Router - Remote Access",
        "mac": "00:d0:cf:80:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/gateway/ewon-flexy"],
    },
    {
        "auth": "mab",
        "persona": "Industrial Gateway",
        "device_name": "gateway-redlion-01",
        "department": "OT",
        "manufacturer": "Red Lion",
        "description": "Red Lion Data Station Plus - Protocol Converter & HMI",
        "mac": "00:01:cb:80:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/gateway/redlion-dsp"],
    },

    # -------------------------------------------------------------------------
    # RTUs / Remote Terminal Units (3)
    # -------------------------------------------------------------------------
    {
        "auth": "mab",
        "persona": "RTU",
        "device_name": "rtu-roc809-emerson-01",
        "department": "OT",
        "manufacturer": "Emerson",
        "description": "Emerson ROC809 Remote Operations Controller - Pipeline Station A",
        "mac": "00:00:4f:90:01:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/rtu/roc809-a"],
    },
    {
        "auth": "mab",
        "persona": "RTU",
        "device_name": "rtu-560-abb-01",
        "department": "OT",
        "manufacturer": "ABB",
        "description": "ABB RTU560 Remote Terminal Unit - Substation Monitoring",
        "mac": "00:30:11:90:02:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/rtu/abb-560"],
    },
    {
        "auth": "mab",
        "persona": "RTU",
        "device_name": "rtu-d20mx-ge-01",
        "department": "OT",
        "manufacturer": "GE",
        "description": "GE D20MX RTU - Distribution Automation",
        "mac": "00:90:d0:90:03:01",
        "ssid": "netlab_iot",
        "urls": ["http://192.168.31.2/ot/rtu/ge-d20mx"],
    },
]


def get_identities(base_url: str) -> list:
    req = urllib.request.Request(f"{base_url}/api/identities")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def set_identities(base_url: str, identities: list) -> dict:
    data = json.dumps(identities).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/identities",
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def main():
    parser = argparse.ArgumentParser(description="Add 50 OT devices to Clarion Lab orchestrator")
    parser.add_argument("--url", default=ORCHESTRATOR_URL, help="Orchestrator base URL")
    parser.add_argument("--dry-run", action="store_true", help="Print what would be added without writing")
    args = parser.parse_args()

    print(f"Orchestrator: {args.url}")
    print(f"OT devices to add: {len(OT_DEVICES)}")

    # 1. Fetch current identities
    try:
        current = get_identities(args.url)
    except Exception as e:
        print(f"ERROR: Could not fetch current identities: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Current identities in DB: {len(current)}")

    # 2. Check for MAC / device_name conflicts
    existing_macs = {i.get("mac", "").lower() for i in current}
    existing_names = {i.get("device_name", "").lower() for i in current}
    conflicts = []
    for dev in OT_DEVICES:
        if dev["mac"].lower() in existing_macs:
            conflicts.append(f"MAC conflict: {dev['mac']} ({dev['device_name']})")
        if dev["device_name"].lower() in existing_names:
            conflicts.append(f"Name conflict: {dev['device_name']}")

    if conflicts:
        print("\nWARNING: Conflicts detected:")
        for c in conflicts:
            print(f"  {c}")
        print("Aborting. Resolve conflicts before running.")
        sys.exit(1)

    # 3. Show summary
    print("\nOT devices to add:")
    personas = {}
    for dev in OT_DEVICES:
        p = dev["persona"]
        personas[p] = personas.get(p, 0) + 1
    for persona, count in sorted(personas.items()):
        print(f"  {persona:<25} {count}")

    if args.dry_run:
        print("\n[dry-run] No changes written.")
        return

    # 4. Append and push
    merged = current + OT_DEVICES
    try:
        result = set_identities(args.url, merged)
    except Exception as e:
        print(f"ERROR: Could not update identities: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"\nResult: {result}")
    print(f"Total identities now in DB: {len(merged)}")
    print(f"  Previous: {len(current)}")
    print(f"  Added:    {len(OT_DEVICES)}")
    print("Done.")


if __name__ == "__main__":
    main()

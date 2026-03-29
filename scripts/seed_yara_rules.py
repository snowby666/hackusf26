import asyncio
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from motor.motor_asyncio import AsyncIOMotorClient

SEED_RULES = [
    {
        "_id": "RULE-SEED-001",
        "name": "SuspiciousJScriptDropper",
        "family": "Generic",
        "rule_type": "yara",
        "rule_text": '''rule SuspiciousJScriptDropper {
    meta:
        description = "Detects suspicious JScript files with dropper behavior"
        author = "SentinelHive"
        severity = "HIGH"
    strings:
        $wscript = "WScript.Shell" ascii nocase
        $adodb = "ADODB.Stream" ascii nocase
        $xmlhttp = "MSXML2.XMLHTTP" ascii nocase
        $run = ".Run" ascii nocase
        $write = ".Write" ascii nocase
        $savetofile = ".SaveToFile" ascii nocase
    condition:
        2 of them
}''',
        "status": "production",
        "fp_rate": 0.005,
        "detection_rate": 0.85,
        "validated": True,
    },
    {
        "_id": "RULE-SEED-002",
        "name": "PowerShellEncodedCommand",
        "family": "Generic",
        "rule_type": "yara",
        "rule_text": '''rule PowerShellEncodedCommand {
    meta:
        description = "Detects PowerShell encoded command execution patterns"
        author = "SentinelHive"
        severity = "HIGH"
    strings:
        $enc1 = "-EncodedCommand" ascii nocase
        $enc2 = "-enc " ascii nocase
        $enc3 = "FromBase64String" ascii nocase
        $bypass = "-ExecutionPolicy Bypass" ascii nocase
        $hidden = "-WindowStyle Hidden" ascii nocase
        $iex = "IEX" ascii nocase
    condition:
        2 of them
}''',
        "status": "production",
        "fp_rate": 0.01,
        "detection_rate": 0.90,
        "validated": True,
    },
    {
        "_id": "RULE-SEED-003",
        "name": "SuspiciousPEPacked",
        "family": "Generic",
        "rule_type": "yara",
        "rule_text": '''rule SuspiciousPEPacked {
    meta:
        description = "Detects PE files with high entropy sections indicating packing"
        author = "SentinelHive"
        severity = "MEDIUM"
    strings:
        $mz = { 4D 5A }
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $aspack = ".aspack" ascii
        $themida = ".themida" ascii
    condition:
        $mz at 0 and any of ($upx0, $upx1, $aspack, $themida)
}''',
        "status": "production",
        "fp_rate": 0.02,
        "detection_rate": 0.80,
        "validated": True,
    },
    {
        "_id": "RULE-SEED-004",
        "name": "OfficeMacroAutoExec",
        "family": "Generic",
        "rule_type": "yara",
        "rule_text": '''rule OfficeMacroAutoExec {
    meta:
        description = "Detects Office documents with auto-executing macros"
        author = "SentinelHive"
        severity = "HIGH"
    strings:
        $auto1 = "AutoOpen" ascii nocase
        $auto2 = "Auto_Open" ascii nocase
        $auto3 = "Document_Open" ascii nocase
        $auto4 = "Workbook_Open" ascii nocase
        $shell = "Shell" ascii nocase
        $powershell = "powershell" ascii nocase
        $cmd = "cmd.exe" ascii nocase
        $wscript = "WScript" ascii nocase
    condition:
        any of ($auto*) and any of ($shell, $powershell, $cmd, $wscript)
}''',
        "status": "production",
        "fp_rate": 0.008,
        "detection_rate": 0.88,
        "validated": True,
    },
    {
        "_id": "RULE-SEED-005",
        "name": "RegistryPersistence",
        "family": "Generic",
        "rule_type": "yara",
        "rule_text": '''rule RegistryPersistence {
    meta:
        description = "Detects strings related to registry persistence mechanisms"
        author = "SentinelHive"
        severity = "HIGH"
    strings:
        $run1 = "CurrentVersion\\\\Run" ascii nocase
        $run2 = "CurrentVersion\\\\RunOnce" ascii nocase
        $svc = "CurrentVersion\\\\Services" ascii nocase
        $task = "Schedule\\\\TaskCache" ascii nocase
        $winlogon = "Winlogon\\\\Shell" ascii nocase
    condition:
        any of them
}''',
        "status": "production",
        "fp_rate": 0.015,
        "detection_rate": 0.92,
        "validated": True,
    },
]


async def seed():
    uri = os.environ.get("MONGODB_URI")
    if not uri:
        print("ERROR: MONGODB_URI not set")
        sys.exit(1)

    client = AsyncIOMotorClient(uri)
    db = client[os.environ.get("MONGODB_DB_NAME", "sentinelhive")]

    now = datetime.now(timezone.utc).isoformat()
    for rule in SEED_RULES:
        rule["created_at"] = now
        try:
            await db.yara_rules.replace_one({"_id": rule["_id"]}, rule, upsert=True)
            print(f"  Seeded: {rule['name']}")
        except Exception as e:
            print(f"  Error seeding {rule['name']}: {e}")

    count = await db.yara_rules.count_documents({})
    print(f"\nTotal YARA rules in database: {count}")
    client.close()


if __name__ == "__main__":
    asyncio.run(seed())

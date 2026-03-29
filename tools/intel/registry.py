from tools.intel.virustotal import VirusTotalSource
from tools.intel.malwarebazaar import MalwareBazaarSource
from tools.intel.urlhaus import URLhausSource
from tools.intel.threatfox import ThreatFoxSource
from tools.intel.abuseipdb import AbuseIPDBSource
from tools.intel.shodan import ShodanSource
from tools.intel.polyswarm import PolySwarmSource
from tools.intel.filescan import FilescanSource
from tools.intel.checkthesum import CheckTheSumSource
from tools.intel.circl import CIRCLSource

ALL_SOURCES = [
    # Free, no key required
    MalwareBazaarSource(),
    URLhausSource(),
    ThreatFoxSource(),
    CheckTheSumSource(),
    CIRCLSource(),
    # Free key available (user has real keys configured)
    VirusTotalSource(),
    AbuseIPDBSource(),
    ShodanSource(),
    PolySwarmSource(),
    FilescanSource(),
]

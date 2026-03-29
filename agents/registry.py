from agents.message_bus import MessageBus
from agents.director.agent import DirectorAgent
from agents.triage.agent import TriageAgent
from agents.reverse_engineer.agent import ReverseEngineerAgent
from agents.behavioral.agent import BehavioralAgent
from agents.intel.agent import IntelAgent
from agents.detection.agent import DetectionAgent
from agents.remediation.agent import RemediationAgent

AGENT_MODEL_MAP = {
    "director": "claude-opus-4-6",
    "re": "claude-opus-4-6",
    "triage": "claude-sonnet-4-6",
    "behavioral": "claude-sonnet-4-6",
    "intel": "claude-sonnet-4-6",
    "detection": "claude-sonnet-4-6",
    "remediation": "claude-sonnet-4-6",
}


def create_swarm(bus: MessageBus = None) -> dict:
    if bus is None:
        bus = MessageBus()
    return {
        "director": DirectorAgent(bus),
        "triage": TriageAgent(bus),
        "re": ReverseEngineerAgent(bus),
        "behavioral": BehavioralAgent(bus),
        "intel": IntelAgent(bus),
        "detection": DetectionAgent(bus),
        "remediation": RemediationAgent(bus),
        "_bus": bus,
    }

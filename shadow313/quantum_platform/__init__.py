"""Local-first quantum computing subsystem for Shadow313 NEXUS."""

from .engine import ALGORITHMS, QuantumThoughtEngine, UnsupportedQuantumGoalError
from .models import AlgorithmPlan, ExecutionResult, JobState

__all__ = [
    "ALGORITHMS",
    "AlgorithmPlan",
    "ExecutionResult",
    "JobState",
    "QuantumThoughtEngine",
    "UnsupportedQuantumGoalError",
]

__version__ = "0.1.0"

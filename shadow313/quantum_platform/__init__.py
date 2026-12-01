"""Local-first quantum computing subsystem for Shadow313 NEXUS."""

from .engine import ALGORITHMS, QuantumThoughtEngine, UnsupportedQuantumGoalError
from .models import AlgorithmPlan, ExecutionResult, JobState

__all__ = [
    "ALGORITHMS",
    "AlgorithmPlan",
    "ExecutionResult",
    "JobState",
    "QuantumThoughtEngine",
    "UnsupportedQuantumGoal",
]

__version__ = "0.1.0"

"""Focused contract tests for the V2 RAG and Agent kernel adapters."""

from shadow313.core.kernel import Kernel


def test_rag_adapter_loads_into_kernel():
    kernel = Kernel(output_fmt="plain")
    module = kernel.get_module("rag")

    assert module is not None
    assert module.kernel is kernel


def test_rag_adapter_exposes_underlying_engine():
    kernel = Kernel(output_fmt="plain")
    module = kernel.get_module("rag")

    assert module is not None
    assert hasattr(module, "engine")
    assert module.engine.ai is kernel.ai


def test_rag_adapter_registers_rag_namespace():
    kernel = Kernel(output_fmt="plain")

    assert "rag" in kernel.registered_commands()
    assert callable(kernel._registry["rag"])


def test_agent_adapter_loads_into_kernel():
    kernel = Kernel(output_fmt="plain")
    module = kernel.get_module("agent")

    assert module is not None
    assert module.kernel is kernel


def test_agent_adapter_exposes_underlying_executor():
    kernel = Kernel(output_fmt="plain")
    module = kernel.get_module("agent")

    assert module is not None
    assert hasattr(module, "executor")
    assert module.executor.kernel is kernel


def test_agent_adapter_registers_agent_namespace():
    kernel = Kernel(output_fmt="plain")

    assert "agent" in kernel.registered_commands()
    assert callable(kernel._registry["agent"])


def test_rag_and_agent_have_no_loader_errors():
    kernel = Kernel(output_fmt="plain")

    errors = {
        item["module"]: item
        for item in kernel.load_errors
        if item.get("module") in {"rag", "agent"}
    }

    assert errors == {}

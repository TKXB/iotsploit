"""Subprocess execution backend for IoTSploit ToolManager."""

from __future__ import annotations

import logging
import os
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class ExecutionResult:
    """Standardized tool execution result."""

    success: bool
    return_code: int
    stdout: str
    stderr: str
    execution_time: float
    command: str
    tool_path: str
    backend: str
    metadata: Optional[Dict[str, Any]] = None


class SubprocessBackend:
    """Default subprocess-based execution backend."""

    name = "subprocess"

    def __init__(self) -> None:
        self.logger = logging.getLogger("execution.subprocess")

    def is_available(self) -> bool:
        return True

    def execute(
        self,
        tool_path: str,
        args: List[str],
        working_dir: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
    ) -> ExecutionResult:
        command = [tool_path] + args
        command_str = " ".join(command)
        exec_env = os.environ.copy()
        if env:
            exec_env.update(env)

        self.logger.debug("Executing: %s", command_str)
        start_time = time.time()

        try:
            result = subprocess.run(
                command,
                cwd=working_dir,
                env=exec_env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return ExecutionResult(
                success=result.returncode == 0,
                return_code=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
                execution_time=time.time() - start_time,
                command=command_str,
                tool_path=tool_path,
                backend=self.name,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            return ExecutionResult(
                success=False,
                return_code=-1,
                stdout=stdout,
                stderr=f"Command timed out after {timeout} seconds",
                execution_time=time.time() - start_time,
                command=command_str,
                tool_path=tool_path,
                backend=self.name,
            )
        except Exception as exc:
            return ExecutionResult(
                success=False,
                return_code=-1,
                stdout="",
                stderr=str(exc),
                execution_time=time.time() - start_time,
                command=command_str,
                tool_path=tool_path,
                backend=self.name,
            )


class ExecutionBackendManager:
    """Manages tool execution via SubprocessBackend."""

    def __init__(self) -> None:
        self.default_backend = "subprocess"
        self.backends: Dict[str, SubprocessBackend] = {self.default_backend: SubprocessBackend()}

    def get_backend(self, name: Optional[str] = None) -> SubprocessBackend:
        backend_name = name or self.default_backend
        if backend_name not in self.backends:
            logger.warning("Backend '%s' not available, falling back to '%s'", backend_name, self.default_backend)
            backend_name = self.default_backend
        return self.backends[backend_name]

    def list_available_backends(self) -> List[str]:
        return list(self.backends.keys())

    def get_status(self) -> Dict[str, Any]:
        return {
            "default_backend": self.default_backend,
            "available_backends": self.list_available_backends(),
            "total_backends": len(self.backends),
        }

    def execute(
        self,
        tool_path: str,
        args: List[str],
        backend: Optional[str] = None,
        **kwargs: Any,
    ) -> ExecutionResult:
        return self.get_backend(backend).execute(tool_path, args, **kwargs)


_backend_manager: Optional[ExecutionBackendManager] = None


def get_execution_backend_manager() -> ExecutionBackendManager:
    """Return the singleton execution backend manager."""
    global _backend_manager
    if _backend_manager is None:
        _backend_manager = ExecutionBackendManager()
    return _backend_manager

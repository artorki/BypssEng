import asyncio
import logging
import platform
import secrets
from typing import List, Optional

logger = logging.getLogger("NetAnalyzer")


class ProcessManager:
    def __init__(self):
        self.active_procs: List[asyncio.subprocess.Process] = []
        self.bootstrap_procs: List[asyncio.subprocess.Process] = []
        self.strategy_lock = asyncio.Lock()
        self.job_handle = None

        if platform.system().lower() == "windows":
            try:
                import win32job

                self.job_handle = win32job.CreateJobObject(
                    None, "BypssEng-" + secrets.token_hex(16)
                )
                info = win32job.QueryInformationJobObject(
                    self.job_handle, win32job.JobObjectExtendedLimitInformation
                )
                info["BasicLimitInformation"]["LimitFlags"] = (
                    win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                )
                win32job.SetInformationJobObject(
                    self.job_handle, win32job.JobObjectExtendedLimitInformation, info
                )
                logger.info("Job Object created for zombie process prevention.")
            except ImportError:
                logger.warning("pywin32 not installed. Zombie prevention disabled.")
            except Exception as e:
                logger.error(f"Job Object creation failed: {e}")

    def _assign_to_job(self, proc: asyncio.subprocess.Process):
        if self.job_handle:
            try:
                import win32api
                import win32con
                import win32job

                win32job.AssignProcessToJobObject(
                    self.job_handle,
                    win32api.OpenProcess(
                        win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE,
                        False,
                        proc.pid,
                    ),
                )
            except Exception as e:
                logger.debug(f"Failed to assign process to job: {e}")

    def register_bootstrap_proc(self, proc: Optional[asyncio.subprocess.Process]):

        if proc is None:
            return
        self.bootstrap_procs.append(proc)
        self._assign_to_job(proc)
        logger.info(f"Bootstrap process registered (PID: {proc.pid}).")

    async def stop_bootstrap_proc(self, proc: Optional[asyncio.subprocess.Process]):

        if proc is None:
            return
        if proc in self.bootstrap_procs:
            self.bootstrap_procs.remove(proc)
        if proc.returncode is None:
            try:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=10)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                logger.info(f"Bootstrap process stopped (PID: {proc.pid}).")
            except Exception as e:
                logger.error(f"Error stopping bootstrap process: {e}")

    async def cleanup_bootstrap_procs(self):

        for proc in self.bootstrap_procs[:]:
            await self.stop_bootstrap_proc(proc)

    async def dispose(self, processes):
        for proc in processes:
            if proc.returncode is None:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=2)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                except ProcessLookupError:
                    pass

    async def cleanup_child_processes(self):
        await self.dispose(self.active_procs)
        self.active_procs.clear()

    async def test_current_proxy_health(self, proxy_port: int) -> bool:
        from bypsseng.diagnosis.quality import measure

        if not self.active_procs or any(
            p.returncode is not None for p in self.active_procs
        ):
            return False
        return (await measure(proxy_port, sample=False))["ok"]

    async def suspend_process(self, proc: asyncio.subprocess.Process):
        try:
            import psutil

            p = psutil.Process(proc.pid)
            p.suspend()
            logger.info(f"Process {proc.pid} suspended to save resources.")
        except Exception as e:
            logger.debug(f"Suspend failed: {e}")

    async def resume_process(self, proc: asyncio.subprocess.Process):
        try:
            import psutil

            p = psutil.Process(proc.pid)
            p.resume()
            logger.info(f"Process {proc.pid} resumed.")
        except Exception as e:
            logger.debug(f"Resume failed: {e}")


pm = ProcessManager()

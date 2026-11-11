"""Bounded static-only entry point for the development goal dialog."""
import signal
from rea_orchestrator import AnalysisStopped
from rea_llm_orchestration import main


def pause(signum, frame):
    raise AnalysisStopped('Local goal analysis paused')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, pause)
    main(static_ui=True)

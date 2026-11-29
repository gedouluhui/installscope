"""Read-only, declared-scheme wheel payload ownership analysis."""
__version__ = '0.1.2'

from .analysis import audit_wheels

__all__ = ['audit_wheels', '__version__']

"""Lightweight stdlib runtime contract guards (@requires / @ensures).

Follows the rattle-kit contract pattern with zero external dependencies.
"""

from __future__ import annotations

import functools
import inspect
from typing import Any, Callable, TypeVar

F = TypeVar("F", bound=Callable[..., Any])


class ContractViolation(AssertionError):
    """Raised when a precondition (@requires) or postcondition (@ensures) fails."""


def _bind_arguments(func: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    sig = inspect.signature(func)
    bound = sig.bind_partial(*args, **kwargs)
    bound.apply_defaults()
    return dict(bound.arguments)


def requires(predicate: Callable[[dict[str, Any]], bool], message: str) -> Callable[[F], F]:
    """Check a precondition on bound call arguments before executing `func`."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = _bind_arguments(func, args, kwargs)
            if not predicate(bound):
                raise ContractViolation(f"Precondition failed in {func.__qualname__}: {message}")
            return func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator


def ensures(predicate: Callable[[Any, dict[str, Any]], bool], message: str) -> Callable[[F], F]:
    """Check a postcondition on `(result, bound_args)` after executing `func`."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = _bind_arguments(func, args, kwargs)
            result = func(*args, **kwargs)
            if not predicate(result, bound):
                raise ContractViolation(f"Postcondition failed in {func.__qualname__}: {message}")
            return result

        return wrapper  # type: ignore[return-value]

    return decorator

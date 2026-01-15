"""Application configuration and environment setup."""

import logging
import os

from dotenv import find_dotenv, load_dotenv

# pylint: disable=W1203

logger = logging.getLogger(__name__)


def setup_env() -> None:
    """Load environment variables from .env file."""
    logger.info("Loading environment variables from .env file")
    try:
        load_dotenv(find_dotenv())
    except Exception as exc:
        logger.exception(f"Failed to load .env file: {exc}")
        raise


def get_config() -> dict[str, str | int]:
    """Get configuration from environment variables with defaults."""
    return {
        "host": os.getenv("HOST", "0.0.0.0"),
        "port": int(os.getenv("PORT", "3000")),
        "log_level": os.getenv("LOG_LEVEL", "INFO").upper(),
    }

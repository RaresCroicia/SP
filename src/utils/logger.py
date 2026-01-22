#!/usr/bin/env python3
"""
Centralized logging system for SSL Stripping attack demonstration.
Provides colored console output and JSON file logging.
"""

import json
import os
import sys
from datetime import datetime
from enum import Enum
from colorama import Fore, Style, init

# Initialize colorama for cross-platform colored output
init(autoreset=True)


class LogLevel(Enum):
    """Log level definitions"""
    INFO = "INFO"
    WARNING = "WARNING"
    ATTACK = "ATTACK"
    CAPTURE = "CAPTURE"
    ERROR = "ERROR"
    SUCCESS = "SUCCESS"


class AttackLogger:
    """Centralized logger for attack events"""

    def __init__(self, log_file=None, console_output=True):
        """
        Initialize logger

        Args:
            log_file: Path to JSON log file (default: results/logs/attack.log)
            console_output: Whether to print to console (default: True)
        """
        self.console_output = console_output
        self.log_file = log_file or os.path.join("results", "logs", "attack.log")
        self.events = []

        # Ensure log directory exists
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)

        # Color mapping for different log levels
        self.colors = {
            LogLevel.INFO: Fore.CYAN,
            LogLevel.WARNING: Fore.YELLOW,
            LogLevel.ATTACK: Fore.RED,
            LogLevel.CAPTURE: Fore.MAGENTA,
            LogLevel.ERROR: Fore.RED,
            LogLevel.SUCCESS: Fore.GREEN,
        }

    def _get_timestamp(self):
        """Get current timestamp in ISO format"""
        return datetime.now().isoformat()

    def log(self, level, message, data=None):
        """
        Log an event

        Args:
            level: LogLevel enum value
            message: Human-readable message
            data: Optional dictionary with additional data
        """
        timestamp = self._get_timestamp()

        # Create log entry
        entry = {
            "timestamp": timestamp,
            "level": level.value,
            "message": message,
        }

        if data:
            entry["data"] = data

        # Store in memory
        self.events.append(entry)

        # Console output
        if self.console_output:
            color = self.colors.get(level, Fore.WHITE)
            level_str = f"[{level.value}]".ljust(10)
            time_str = datetime.now().strftime("%H:%M:%S")

            print(f"{color}{time_str} {level_str}{Style.RESET_ALL} {message}")

            if data:
                for key, value in data.items():
                    print(f"  {Fore.LIGHTBLACK_EX}├─ {key}: {value}{Style.RESET_ALL}")

        # File output (append to JSON file)
        self._write_to_file(entry)

    def _write_to_file(self, entry):
        """Write log entry to JSON file"""
        try:
            # Read existing logs
            if os.path.exists(self.log_file):
                with open(self.log_file, 'r') as f:
                    try:
                        logs = json.load(f)
                        if not isinstance(logs, list):
                            logs = []
                    except json.JSONDecodeError:
                        logs = []
            else:
                logs = []

            # Append new entry
            logs.append(entry)

            # Write back
            with open(self.log_file, 'w') as f:
                json.dump(logs, f, indent=2)
        except Exception as e:
            print(f"{Fore.RED}Failed to write log to file: {e}{Style.RESET_ALL}", file=sys.stderr)

    def info(self, message, **kwargs):
        """Log info message"""
        self.log(LogLevel.INFO, message, kwargs if kwargs else None)

    def warning(self, message, **kwargs):
        """Log warning message"""
        self.log(LogLevel.WARNING, message, kwargs if kwargs else None)

    def attack(self, message, **kwargs):
        """Log attack event"""
        self.log(LogLevel.ATTACK, message, kwargs if kwargs else None)

    def capture(self, message, **kwargs):
        """Log captured data"""
        self.log(LogLevel.CAPTURE, message, kwargs if kwargs else None)

    def error(self, message, **kwargs):
        """Log error message"""
        self.log(LogLevel.ERROR, message, kwargs if kwargs else None)

    def success(self, message, **kwargs):
        """Log success message"""
        self.log(LogLevel.SUCCESS, message, kwargs if kwargs else None)

    def print_summary(self):
        """Print summary statistics"""
        if not self.events:
            print(f"\n{Fore.YELLOW}No events logged{Style.RESET_ALL}")
            return

        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"ATTACK SUMMARY")
        print(f"{'='*60}{Style.RESET_ALL}\n")

        # Count by level
        level_counts = {}
        for event in self.events:
            level = event["level"]
            level_counts[level] = level_counts.get(level, 0) + 1

        print(f"Total Events: {Fore.WHITE}{len(self.events)}{Style.RESET_ALL}")
        for level, count in level_counts.items():
            color = self.colors.get(LogLevel[level], Fore.WHITE)
            print(f"  {color}{level}: {count}{Style.RESET_ALL}")

        print(f"\n{Fore.CYAN}Log file: {self.log_file}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")

    def clear_logs(self):
        """Clear log file and in-memory events"""
        self.events = []
        if os.path.exists(self.log_file):
            os.remove(self.log_file)
        self.info("Logs cleared")


# Global logger instance
_global_logger = None


def get_logger(log_file=None, console_output=True):
    """
    Get or create global logger instance

    Args:
        log_file: Path to log file (only used on first call)
        console_output: Enable console output (only used on first call)

    Returns:
        AttackLogger instance
    """
    global _global_logger
    if _global_logger is None:
        _global_logger = AttackLogger(log_file, console_output)
    return _global_logger


if __name__ == "__main__":
    # Test the logger
    logger = get_logger()

    logger.info("Logger test starting")
    logger.warning("This is a warning", component="test")
    logger.attack("ARP packet sent", target_ip="10.0.0.2", target_mac="aa:bb:cc:dd:ee:ff")
    logger.capture("Credentials captured", username="admin", password="password123")
    logger.success("Attack completed successfully")
    logger.error("Something went wrong", error="Test error")

    logger.print_summary()

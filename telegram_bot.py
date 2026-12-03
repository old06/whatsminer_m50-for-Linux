#!/usr/bin/env python3
"""Telegram interface for DeviceMonitor."""

import functools
import html
import logging
import os
import asyncio
from typing import Awaitable, Callable, List, Set, TypeVar

from telegram import Update
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CommandHandler,
    ContextTypes,
)

from asic import (
    DeviceMonitor,
    DeviceError,
    ValidationError,
    OVERHEAT_TEMP,
    configure_logging,
)


T = TypeVar("T")
CommandCallback = Callable[[Update, ContextTypes.DEFAULT_TYPE], Awaitable[T]]
MAX_STATUS_MESSAGE_LENGTH = 4000


def _allowed_user_ids() -> Set[int]:
    raw_ids = os.getenv("TELEGRAM_ALLOWED_USER_IDS", "")
    try:
        return {int(value.strip()) for value in raw_ids.split(",") if value.strip()}
    except ValueError as exc:
        raise ValueError(
            "TELEGRAM_ALLOWED_USER_IDS must contain only numeric Telegram IDs"
        ) from exc


def authorized(
    handler: CommandCallback[T],
) -> CommandCallback[T]:
    @functools.wraps(handler)
    async def wrapper(
        self: "TelegramBot",
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> T:
        user = update.effective_user
        if user is None or user.id not in self.allowed_user_ids:
            if update.effective_message:
                await update.effective_message.reply_text("Access denied.")
            logging.warning(
                "Telegram request denied for user_id=%s",
                user.id if user else "unknown",
            )
            return None  # type: ignore[return-value]
        return await handler(self, update, context)

    return wrapper


def _selected_devices(monitor: DeviceMonitor, arguments: List[str]) -> Set[str]:
    try:
        devices = monitor.resolve_devices(arguments)
    except ValueError:
        raise
    if not devices:
        raise ValueError("Device/group list is empty. Scan the network first.")
    return devices


def _status_summary(devices: List[dict]) -> str:
    online = [d for d in devices if d.get("online")]
    total_hashrate = sum(d.get("hashrate", 0) for d in online)
    total_power = sum(d.get("power", 0) for d in online)
    avg_temp = (
        sum(d.get("temp", 0) for d in online) / len(online)
        if online
        else 0
    )
    online_count = len(online)
    offline_count = len(devices) - online_count
    error_count = sum(len(device.get("errors", [])) for device in devices)
    critical_count = sum(
        any(error.get("critical") for error in device.get("errors", []))
        for device in devices
    )

    return (
        "<b>Device Status</b>\n"
        f"Devices: <b>{len(devices)}</b> (ON: <b>{online_count}</b>, OFF: <b>{offline_count}</b>)\n"
        f"Hashrate: <b>{total_hashrate:.1f}</b> TH/s | "
        f"Power: <b>{total_power / 1000:.1f}</b> kW | "
        f"Average temp: <b>{avg_temp:.1f}</b>°C\n"
        f"Errors: <b>{error_count}</b> | "
        f"Critical devices: <b>{critical_count}</b>\n"
    )


def _device_line(device: dict, index: int) -> str:
    errors = device.get("errors", [])
    critical = any(error.get("critical") for error in errors)
    status = "CRITICAL" if critical else "ERROR" if errors else (
        "ON" if device.get("online") else "OFF"
    )
    temp = device.get("temp", 0)
    hashrate = device.get("hashrate", 0)
    power = device.get("power", 0) / 1000
    warning = " ❗" if temp > OVERHEAT_TEMP else ""
    error_summary = f" | Errors: {len(errors)}" if errors else ""
    return (
        f"{index}. <code>{html.escape(device['ip'])}</code> — "
        f"<b>{status}</b> | "
        f"{hashrate:.1f} TH/s | "
        f"{temp:.1f}°C | "
        f"{power:.1f} kW{error_summary}{warning}"
    )


def _chunk_status_message(prefix: str, lines: List[str]) -> List[str]:
    chunks = []
    current = prefix
    for line in lines:
        candidate = f"{current}\n{line}" if current else line
        if len(candidate) > MAX_STATUS_MESSAGE_LENGTH and current:
            chunks.append(current)
            current = line
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def _help_text() -> str:
    return (
        "<b>Commands</b>\n"
        "/status [IP ...] — device status, sorted by hashrate\n"
        "/devices [IP ...] — alias for /status\n"
        "/reboot [IP ...] — reboot devices\n"
        "/power &lt;0..99999&gt; [IP ...] — set power limit\n"
        "/mode &lt;normal|low|high&gt; [IP ...] — set power mode\n"
        "/groups — list device groups\n"
        "/group &lt;name&gt; [IP ...] — assign devices to a group\n"
        "/ungroup [IP ...] — remove devices from all groups\n"
        "/help — this help\n\n"
        "Without IP/group list, command applies to all devices. "
        "IP and group names may be combined."
    )


class TelegramBot:
    def __init__(self, monitor: DeviceMonitor, allowed_user_ids: Set[int]):
        self.monitor = monitor
        self.allowed_user_ids = allowed_user_ids
        self.operation_lock = asyncio.Lock()

    async def whoami(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        user = update.effective_user
        if update.effective_message and user:
            await update.effective_message.reply_text(
                f"Your Telegram user ID: {user.id}\n"
                "Add this number to TELEGRAM_ALLOWED_USER_IDS."
            )

    @authorized
    async def help(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        await update.effective_message.reply_text(_help_text(), parse_mode="HTML")

    @authorized
    async def status(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        try:
            devices = _selected_devices(self.monitor, context.args)
            results = await self._get_devices(devices)
            results = sorted(
                results,
                key=lambda device: (
                    device.get("online", False),
                    device.get("hashrate", 0),
                ),
                reverse=True,
            )
            if not results:
                await update.effective_message.reply_text("No data.")
                return

            overheat_devices = [d for d in results if d.get("temp", 0) > OVERHEAT_TEMP]
            message = _status_summary(results)
            if overheat_devices:
                names = ", ".join(html.escape(d["ip"]) for d in overheat_devices)
                message += (
                    f"<b>WARNING:</b> temperature exceeded on devices: {names}.\n"
                )
            device_lines = [
                _device_line(device, idx + 1)
                for idx, device in enumerate(results)
            ]
            for chunk in _chunk_status_message(message, device_lines):
                await update.effective_message.reply_text(
                    chunk,
                    parse_mode="HTML",
                    disable_web_page_preview=True,
                )
        except ValueError as exc:
            await update.effective_message.reply_text(str(exc))

    @authorized
    async def reboot(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        try:
            async with self.operation_lock:
                self.monitor.selected_devices = _selected_devices(
                    self.monitor, context.args
                )
                await self.monitor._init_async_resources()
                device_count = await self.monitor.reboot_devices()
            message = (
                f"Reboot queued for {device_count} device(s)."
                if device_count
                else "No reboot queued; selected devices "
                "already have pending operations."
            )
            await update.effective_message.reply_text(message)
        except ValueError as exc:
            await update.effective_message.reply_text(str(exc))

    @authorized
    async def power(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        await self._run_numeric_command(
            update, context, "power", "power limit", self.monitor.set_power_limit
        )

    @authorized
    async def mode(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        try:
            if not context.args or context.args[0] not in {"normal", "low", "high"}:
                raise ValueError("Usage: /mode normal|low|high [IP ...]")
            async with self.operation_lock:
                self.monitor.selected_devices = _selected_devices(
                    self.monitor, context.args[1:]
                )
                succeeded = await self.monitor.set_power_mode(context.args[0])
            if not succeeded:
                raise DeviceError(
                    "Not all devices accepted the power mode command."
                )
            await update.effective_message.reply_text(
                f"Performance mode set to {context.args[0]}."
            )
        except (ValueError, DeviceError) as exc:
            await update.effective_message.reply_text(f"Error: {exc}")

    @authorized
    async def groups(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not self.monitor.device_groups:
            await update.effective_message.reply_text("No device groups.")
            return
        lines = ["<b>Device groups</b>"]
        for name in sorted(self.monitor.device_groups):
            members = ", ".join(sorted(self.monitor.device_groups[name]))
            stats = self.monitor.get_group_stats(name)
            summary = (
                f"Хэшрейт: {stats['hashrate']:.1f} TH/s; "
                f"средняя температура: {stats['avg_temp']:.1f}°C; "
                f"потребление: {stats['power']/1000:.1f} kW"
            )
            lines.append(
                f"<b>{html.escape(name)}</b>: {html.escape(summary)}"
                f"\nУстройства: {html.escape(members or '-')} "
                f"(онлайн: {stats['online']}/{stats['devices']})"
            )
        await update.effective_message.reply_text(
            "\n".join(lines), parse_mode="HTML"
        )

    @authorized
    async def group(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        try:
            if not context.args:
                raise ValueError("Usage: /group <name> [IP ...]")
            name = context.args[0]
            devices = _selected_devices(self.monitor, context.args[1:])
            if not context.args[1:]:
                raise ValueError("Specify at least one IP address.")
            self.monitor.assign_devices_to_group(name, devices)
            await update.effective_message.reply_text(
                f"Added {len(devices)} device(s) to group {name}. "
                f"Use /status {name}."
            )
        except ValueError as exc:
            await update.effective_message.reply_text(str(exc))

    @authorized
    async def ungroup(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        try:
            devices = _selected_devices(self.monitor, context.args)
            removed = 0
            for name in list(self.monitor.device_groups):
                before = len(self.monitor.device_groups[name])
                self.monitor.remove_devices_from_group(name, devices)
                removed += before - len(self.monitor.device_groups.get(name, set()))
            await update.effective_message.reply_text(
                f"Removed {removed} device(s) from groups."
            )
        except ValueError as exc:
            await update.effective_message.reply_text(str(exc))

    @authorized
    async def menu(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        message = (
            "<b>Telegram Bot Menu</b>\n"
            "Use these commands to manage ASIC devices:\n"
            "\n"
            "/status [IP ...] — device status, sorted by hashrate\n"
            "/devices [IP ...] — alias for /status\n"
            "/reboot [IP ...] — reboot devices\n"
            "/power &lt;value&gt; [IP ...] — set power limit\n"
            "/mode normal|low|high [IP ...] — set performance mode\n"
            "/groups — list device groups\n"
            "/group &lt;name&gt; [IP ...] — assign devices to a group\n"
            "/ungroup [IP ...] — remove devices from groups\n"
            "/help — show help text\n"
        )
        await update.effective_message.reply_text(
            message, parse_mode="HTML", disable_web_page_preview=True
        )

    async def _run_numeric_command(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        command: str,
        name: str,
        operation: Callable[[int], Awaitable[bool]],
    ) -> None:
        try:
            if not context.args:
                raise ValueError(f"Usage: /{command} <value> [IP ...]")
            value = int(context.args[0])
            async with self.operation_lock:
                self.monitor.selected_devices = _selected_devices(
                    self.monitor, context.args[1:]
                )
                succeeded = await operation(value)
            if not succeeded:
                raise DeviceError(
                    f"Not all devices accepted the {name} command."
                )
            await update.effective_message.reply_text(f"{name.capitalize()} set.")
        except (ValueError, ValidationError, DeviceError) as exc:
            await update.effective_message.reply_text(f"Error: {exc}")

    async def _get_devices(self, devices: Set[str]) -> List[dict]:
        results = await asyncio.gather(
            *(self.monitor.get_device_data(ip) for ip in sorted(devices))
        )
        return list(results)


def build_application(monitor: DeviceMonitor) -> Application:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "")
    if not token:
        raise ValueError("TELEGRAM_BOT_TOKEN is not set")
    allowed_ids = _allowed_user_ids()
    if not allowed_ids:
        raise ValueError("TELEGRAM_ALLOWED_USER_IDS is not set")
    configure_logging()

    bot = TelegramBot(monitor, allowed_ids)

    async def initialize(application: Application) -> None:
        await monitor._init_async_resources()
        bot_info = await application.bot.get_me()
        print(
            f"Telegram bot @{bot_info.username or bot_info.id} started. "
            "Waiting for commands...",
            flush=True,
        )

    async def shutdown(application: Application) -> None:
        await monitor.cleanup()

    application = (
        ApplicationBuilder()
        .token(token)
        .post_init(initialize)
        .post_shutdown(shutdown)
        .build()
    )
    application.add_handler(CommandHandler("start", bot.help))
    application.add_handler(CommandHandler("help", bot.help))
    application.add_handler(CommandHandler("whoami", bot.whoami))
    application.add_handler(CommandHandler("status", bot.status))
    application.add_handler(CommandHandler("devices", bot.status))
    application.add_handler(CommandHandler("reboot", bot.reboot))
    application.add_handler(CommandHandler("power", bot.power))
    application.add_handler(CommandHandler("mode", bot.mode))
    application.add_handler(CommandHandler("powermode", bot.mode))
    application.add_handler(CommandHandler("groups", bot.groups))
    application.add_handler(CommandHandler("group", bot.group))
    application.add_handler(CommandHandler("ungroup", bot.ungroup))
    application.add_handler(CommandHandler("menu", bot.menu))
    application.add_error_handler(_error_handler)
    return application


async def _error_handler(
    update: object, context: ContextTypes.DEFAULT_TYPE
) -> None:
    logging.error("Telegram update handling error: %s", context.error, exc_info=context.error)
    if isinstance(update, Update) and update.effective_message:
        await update.effective_message.reply_text(
            "Internal bot error. Details are logged to asic_monitor.log."
        )


def run_telegram_bot(monitor: DeviceMonitor) -> None:
    """Run the bot until interrupted."""
    application = build_application(monitor)
    # Python 3.14 no longer creates a current event loop implicitly, while
    # python-telegram-bot's run_polling expects one during setup.
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        application.run_polling()
    except Exception:
        logging.exception(
            "Failed to start Telegram bot. Check token and Telegram connectivity."
        )
        raise

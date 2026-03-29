import asyncio
import json
import logging
from collections import deque
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from starlette.websockets import WebSocketState
from api.services.analysis import get_case

logger = logging.getLogger(__name__)
router = APIRouter()

active_connections: dict[str, list[WebSocket]] = {}
recent_events: dict[str, deque] = {}
MAX_REPLAY = 50


@router.websocket("/cases/{case_id}/live")
async def live_feed(websocket: WebSocket, case_id: str):
    await websocket.accept()

    if case_id not in active_connections:
        active_connections[case_id] = []
    active_connections[case_id].append(websocket)

    logger.info(f"WebSocket connected for case {case_id}")

    try:
        case = await get_case(case_id)
        if case:
            case["_id"] = str(case["_id"])
            await _safe_send(websocket, {"type": "case_info", "case": case})

        if case_id in recent_events:
            for evt in recent_events[case_id]:
                await _safe_send(websocket, evt)

        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
                if data == "ping":
                    await _safe_send(websocket, {"type": "pong"})
                    continue

                try:
                    msg = json.loads(data)
                except json.JSONDecodeError:
                    continue

                await _handle_analyst_message(case_id, msg)

            except asyncio.TimeoutError:
                await _safe_send(websocket, {"type": "heartbeat"})
    except WebSocketDisconnect:
        logger.info(f"WebSocket disconnected for case {case_id}")
    except Exception as e:
        logger.debug(f"WebSocket closed for case {case_id}: {e}")
    finally:
        if case_id in active_connections and websocket in active_connections[case_id]:
            active_connections[case_id].remove(websocket)
            if not active_connections[case_id]:
                del active_connections[case_id]


async def _handle_analyst_message(case_id: str, msg: dict):
    """Process incoming analyst messages for human-in-the-loop."""
    msg_type = msg.get("type", "")

    if msg_type == "analyst_guidance":
        guidance = msg.get("message", "").strip()
        if guidance:
            from api.services.pipeline import add_guidance
            add_guidance(case_id, guidance)
            await broadcast_to_case(case_id, {
                "type": "analyst_message",
                "content": guidance,
                "agent": "analyst",
            })
            logger.info(f"Analyst guidance for {case_id}: {guidance[:100]}")

    elif msg_type == "analyst_pause":
        from api.services.pipeline import pause_analysis
        pause_analysis(case_id)
        await broadcast_to_case(case_id, {"type": "analysis_paused"})
        logger.info(f"Analysis paused for {case_id}")

    elif msg_type == "analyst_resume":
        from api.services.pipeline import resume_analysis
        resume_analysis(case_id)
        await broadcast_to_case(case_id, {"type": "analysis_resumed"})
        logger.info(f"Analysis resumed for {case_id}")

    elif msg_type == "analyst_abort":
        from api.services.pipeline import abort_analysis
        abort_analysis(case_id)
        await broadcast_to_case(case_id, {"type": "analysis_aborted"})
        logger.info(f"Analysis aborted for {case_id}")

    elif msg_type == "analyst_checkpoint":
        target_phase = msg.get("target_phase")
        guidance = msg.get("guidance", "").strip()
        if target_phase is not None and isinstance(target_phase, int) and 0 <= target_phase <= 6:
            from api.services.pipeline import request_checkpoint
            await request_checkpoint(case_id, target_phase, guidance)
            logger.info(f"Checkpoint requested for {case_id}: rewind to phase {target_phase}")
        else:
            await broadcast_to_case(case_id, {
                "type": "agent_message", "agent": "system",
                "content": "Invalid checkpoint target.",
            })


async def _safe_send(ws: WebSocket, message: dict):
    if ws.client_state == WebSocketState.CONNECTED:
        try:
            await ws.send_json(message)
        except Exception:
            pass


async def broadcast_to_case(case_id: str, message: dict):
    if case_id not in recent_events:
        recent_events[case_id] = deque(maxlen=MAX_REPLAY)
    recent_events[case_id].append(message)

    if case_id not in active_connections:
        return
    disconnected = []
    for ws in list(active_connections.get(case_id, [])):
        if ws.client_state != WebSocketState.CONNECTED:
            disconnected.append(ws)
            continue
        try:
            await ws.send_json(message)
        except Exception:
            disconnected.append(ws)
    for ws in disconnected:
        conns = active_connections.get(case_id, [])
        if ws in conns:
            conns.remove(ws)
    if case_id in active_connections and not active_connections[case_id]:
        del active_connections[case_id]

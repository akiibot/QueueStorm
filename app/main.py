import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException

from .classifier import classify
from .models import TicketRequest, TicketResponse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("queuestorm")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("QueueStorm Ticket Sorter starting.")
    yield
    logger.info("QueueStorm shutting down.")


app = FastAPI(
    title="QueueStorm Ticket Sorter",
    description="CRM ticket triage for SUST CSE Carnival 2026 — Codex Community Hackathon.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "queuestorm-ticket-sorter",
        "time": int(time.time()),
    }


@app.post("/sort-ticket", response_model=TicketResponse)
def sort_ticket(ticket: TicketRequest):
    if not ticket.message or not ticket.message.strip():
        raise HTTPException(status_code=422, detail="message field cannot be empty")

    result = classify(ticket.message, ticket.channel, ticket.locale)

    return TicketResponse(ticket_id=ticket.ticket_id, **result)

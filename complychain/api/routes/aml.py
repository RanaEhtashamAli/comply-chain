"""
Cross-transaction AML pattern detection (structuring, layering, fan-out,
common beneficiary).

AMLGraph is stateful and in-memory, so a graph built per request would never see
more than the transactions in that request — and cross-transaction detection is
the entire point. A module-level singleton is therefore held here, rehydrated
from the durable edge store on first use so the accumulated history survives a
restart.

Every mutation writes through to the store before or alongside the in-memory
update, so the two cannot diverge if the process dies mid-request.
"""

import logging
import threading
import uuid
from dataclasses import asdict
from typing import Any, Optional

logger = logging.getLogger(__name__)

try:

    from fastapi import APIRouter, HTTPException
    from fastapi.responses import Response
    from pydantic import BaseModel

    from ...persistence import aml_store

    router = APIRouter(prefix="/aml", tags=["aml"])

    # Annotated: see detection.py -- an unannotated None makes the
    # already-built fast path below look like dead code.
    _graph: Any = None
    _graph_lock = threading.Lock()

    def _get_graph() -> Any:
        """The singleton graph, replayed from disk the first time it is asked for."""
        global _graph
        # Read into a local for the unlocked fast path. Checking the global
        # directly narrowed it to None for the rest of the function, which
        # made the second check -- the one that catches another thread
        # having built it while we waited for the lock -- look like dead
        # code. Double-checked locking is the point, so the read moves
        # rather than the check.
        cached = _graph
        if cached is not None:
            return cached
        with _graph_lock:
            if _graph is not None:
                return _graph
            from ...detection.graph import AMLGraph

            graph = AMLGraph()
            replayed = 0
            for row in aml_store.load_edges():
                try:
                    graph.add_transaction(
                        {
                            "originator": row["originator"],
                            "beneficiary": row["beneficiary"],
                            "amount": row["amount"],
                            "timestamp": row["timestamp"],
                        },
                        tx_id=row.get("tx_id"),
                    )
                    replayed += 1
                except Exception:
                    continue
            logger.info(
                "AML graph rehydrated with %d persisted transaction(s)", replayed
            )
            _graph = graph
            return _graph

    def record_transaction(tx_data: dict[str, Any], tx_id: Optional[str] = None) -> str:
        """
        Add one transaction to the graph and the store.

        Exported so /scan can feed the graph without importing route internals.
        Accepts sender/receiver as aliases for originator/beneficiary: the
        Scanner UI's own placeholder uses the former while AMLGraph reads the
        latter, the same mismatch that left every generated SAR with an
        "Unknown" subject.
        """
        normalised = {
            "originator": tx_data.get("originator")
            or tx_data.get("sender")
            or "unknown",
            "beneficiary": tx_data.get("beneficiary")
            or tx_data.get("receiver")
            or "unknown",
            "amount": tx_data.get("amount", 0),
            "timestamp": tx_data.get("timestamp"),
        }
        if not normalised["timestamp"]:
            import time

            normalised["timestamp"] = time.time()

        tx_id = tx_id or str(uuid.uuid4())
        graph = _get_graph()
        graph.add_transaction(normalised, tx_id=tx_id)
        aml_store.append_edge(normalised, tx_id)
        return tx_id

    # -----------------------------------------------------------------

    class TransactionIn(BaseModel):
        originator: Optional[str] = None
        beneficiary: Optional[str] = None
        sender: Optional[str] = None
        receiver: Optional[str] = None
        amount: float = 0
        timestamp: Optional[float] = None
        tx_id: Optional[str] = None

    class AddTransactionsRequest(BaseModel):
        transactions: list[TransactionIn]

    @router.post("/transactions")
    def add_transactions(req: AddTransactionsRequest) -> Any:
        if not req.transactions:
            raise HTTPException(status_code=400, detail="No transactions supplied.")
        ids = []
        for tx in req.transactions:
            try:
                ids.append(record_transaction(tx.model_dump(), tx_id=tx.tx_id))
            except Exception as exc:
                raise HTTPException(
                    status_code=400, detail=f"Could not add transaction: {exc}"
                ) from exc
        return {"added": len(ids), "tx_ids": ids}

    @router.get("/patterns")
    def get_patterns() -> Any:
        graph = _get_graph()
        patterns = [asdict(p) for p in graph.detect_patterns()]
        return {"pattern_count": len(patterns), "patterns": patterns}

    @router.get("/entities/{entity_id}/risk")
    def entity_risk(entity_id: str) -> Any:
        return {"entity_id": entity_id, "risk": _get_graph().get_entity_risk(entity_id)}

    @router.get("/export.gexf")
    def export_gexf() -> Any:
        try:
            gexf = _get_graph().export_gexf()
        except Exception as exc:
            raise HTTPException(
                status_code=500, detail=f"GEXF export failed: {exc}"
            ) from exc
        return Response(
            content=gexf,
            media_type="application/xml",
            headers={"Content-Disposition": 'attachment; filename="aml_graph.gexf"'},
        )

    @router.delete("/graph")
    def reset_graph(older_than_seconds: Optional[int] = None) -> Any:
        """
        Prune the graph, and the store with it.

        Pruning memory alone would resurrect everything on the next restart,
        which is precisely the kind of divergence this module exists to avoid.
        """
        global _graph
        with _graph_lock:
            graph = _get_graph()
            graph.reset(older_than_seconds=older_than_seconds)
            if older_than_seconds is None:
                aml_store.rewrite([])
            else:
                aml_store.rewrite(
                    aml_store.load_edges(window_seconds=older_than_seconds)
                )
            # Drop the singleton so the next request replays from the pruned
            # store, keeping memory and disk provably identical.
            _graph = None
        return {"ok": True, "pruned_older_than_seconds": older_than_seconds}

except ImportError:
    pass

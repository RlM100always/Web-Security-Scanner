import os,sys,tempfile
import socket
sys.path.insert(0,os.path.abspath(os.path.join(os.path.dirname(__file__),'..')))

import pytest
from cryptography.fernet import Fernet
from app.repository import Repository
from app.crypto import hash_password,encrypt_secret
from app.worker import process_webhook
from app.scanner.models import Finding

@pytest.fixture
def webhook_dns(monkeypatch):
    def resolve(host, port, *, type):
        assert host == "example.com"
        assert type == socket.SOCK_STREAM
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)

class FakeResponse:
    status_code=204
    encoding="utf-8"
    def __init__(self,body=b""): self.body=body
    def iter_content(self,size,decode_unicode=False):
        for i in range(0,len(self.body),size): yield self.body[i:i+size]

def setup_repo(path):
    r=Repository(path);r.init_schema()
    owner=r.create_signup("owner@example.com","Owner",hash_password("correct-horse-battery"),"Acme")
    analyst=r.add_member(owner["organization_id"],"analyst@example.com","Analyst",hash_password("analyst-password-123"),"analyst")
    return r,owner,analyst

def test_access_review_snapshot_decisions_and_enforcement():
    with tempfile.TemporaryDirectory() as d:
        r,owner,analyst=setup_repo(os.path.join(d,"access.sqlite3"))
        review=r.create_access_review(owner["organization_id"],"Quarterly access certification",owner["user_id"])
        assert review["summary"]["total"]==2 and review["summary"]["pending"]==2
        owner_item=next(x for x in review["items"] if x["user_id"]==owner["user_id"])
        analyst_item=next(x for x in review["items"] if x["user_id"]==analyst["user_id"])

        r.decide_access_review_item(review["id"],owner_item["id"],owner["organization_id"],"APPROVE","Owner retained",owner["user_id"])
        r.decide_access_review_item(review["id"],analyst_item["id"],owner["organization_id"],"REVOKE","Contract ended",owner["user_id"])
        completed=r.complete_access_review(review["id"],owner["organization_id"],owner["user_id"])
        assert completed["status"]=="COMPLETED" and completed["summary"]["revoke"]==1

        members={m["id"]:m for m in r.list_members(owner["organization_id"])}
        assert members[analyst["user_id"]]["active"]==0
        assert members[owner["user_id"]]["active"]==1

def test_access_review_owner_cannot_be_revoked():
    with tempfile.TemporaryDirectory() as d:
        r,owner,_=setup_repo(os.path.join(d,"owner.sqlite3"))
        review=r.create_access_review(owner["organization_id"],"Owner safety",owner["user_id"])
        owner_item=next(x for x in review["items"] if x["role_snapshot"]=="owner")
        try:
            r.decide_access_review_item(review["id"],owner_item["id"],owner["organization_id"],"REVOKE","No",owner["user_id"])
            assert False,"owner revocation should fail"
        except ValueError:
            pass

def test_webhook_queue_signing_delivery_and_history(monkeypatch, webhook_dns):
    with tempfile.TemporaryDirectory() as d:
        r,owner,_=setup_repo(os.path.join(d,"webhook.sqlite3"))
        key=Fernet.generate_key().decode()
        secret="whsec_test_secret"
        endpoint=r.create_webhook_endpoint(owner["organization_id"],"SOC","https://example.com/hooks",
                                           encrypt_secret(secret,key),["scan.completed"],owner["user_id"])
        queued=r.emit_webhook_event(owner["organization_id"],"scan.completed",{"scan_id":"abc","score":91})
        assert len(queued)==1
        delivery=r.get_webhook_delivery(queued[0])
        assert delivery["status"]=="QUEUED"

        captured={}
        def fake_post(url,data,timeout,allow_redirects,stream,headers):
            captured.update({"url":url,"data":data,"headers":headers,"allow_redirects":allow_redirects,"stream":stream})
            return FakeResponse()
        import app.worker as worker
        monkeypatch.setattr(worker.requests,"post",fake_post)

        class Config:
            APP_ENCRYPTION_KEY=key
        process_webhook(r,Config,{"delivery_id":delivery["id"]})
        after=r.get_webhook_delivery(delivery["id"])
        assert after["status"]=="DELIVERED" and after["response_code"]==204 and after["attempts"]==1
        assert captured["allow_redirects"] is False and captured["stream"] is True
        assert captured["headers"]["X-SentinelScope-Event"]=="scan.completed"
        assert captured["headers"]["X-SentinelScope-Signature"].startswith("sha256=")
        history=r.list_webhook_deliveries(owner["organization_id"])
        assert history[0]["id"]==delivery["id"] and history[0]["status"]=="DELIVERED"


def test_report_export_ledger_preserves_hash_actor_and_scan_context():
    with tempfile.TemporaryDirectory() as d:
        r,owner,_=setup_repo(os.path.join(d,"reports.sqlite3"))
        p=r.create_project("Production","",owner["organization_id"],owner["user_id"])
        t=r.create_target(p["id"],"https://example.com/","Portal",True,True,owner["user_id"])
        scan=r.create_scan(t["id"],t["url"],"standard",owner["user_id"],{})
        r.update_scan(scan["id"],status="COMPLETED",score=88,completed_at=r.now())
        row=r.record_report_export(owner["organization_id"],scan["id"],"pdf",owner["user_id"],"a"*64,4096)
        history=r.list_report_exports(owner["organization_id"])
        assert history[0]["id"]==row["id"]
        assert history[0]["sha256"]=="a"*64 and history[0]["size_bytes"]==4096
        assert history[0]["user_email"]=="owner@example.com" and history[0]["target_url"]=="https://example.com/"
        old="2000-01-01T00:00:00+00:00"
        r.update_scan(scan["id"],completed_at=old)
        assert r.purge_retention(1)==1
        retained=r.list_report_exports(owner["organization_id"])
        assert retained and retained[0]["id"]==row["id"]
        assert retained[0]["target_url"]=="https://example.com/" and retained[0]["score"]==88 and retained[0]["profile"]=="standard"


def test_overdue_finding_escalation_is_daily_deduplicated():
    with tempfile.TemporaryDirectory() as d:
        r,owner,analyst=setup_repo(os.path.join(d,"sla.sqlite3"))
        p=r.create_project("Production","",owner["organization_id"],owner["user_id"])
        t=r.create_target(p["id"],"https://example.com/","Portal",True,True,owner["user_id"])
        scan=r.create_scan(t["id"],t["url"],"standard",owner["user_id"],{})
        finding=Finding("header.csp","Content Security Policy","Headers","FAIL","HIGH","HIGH",t["url"],"missing",
                        "Checks CSP","Weak browser policy","Deploy CSP",["OWASP ASVS V14"],"sla-fingerprint",{})
        r.add_findings(scan["id"],[finding]);r.sync_finding_states(scan["id"])
        state=r.list_finding_states(owner["organization_id"])[0]
        r.update_finding_state(state["id"],owner["organization_id"],{
            "assignee_user_id":analyst["user_id"],"due_at":"2020-01-01","state":"IN_PROGRESS"
        },owner["user_id"])
        first=r.process_overdue_finding_escalations()
        second=r.process_overdue_finding_escalations()
        recipients={x["user_id"] for x in first}
        assert owner["user_id"] in recipients and analyst["user_id"] in recipients
        assert second==[]
        history=r.list_finding_escalations(owner["organization_id"])
        assert len(history)==2 and all(x["finding_state_id"]==state["id"] for x in history)


def test_webhook_response_body_is_bounded(monkeypatch, webhook_dns):
    with tempfile.TemporaryDirectory() as d:
        r,owner,_=setup_repo(os.path.join(d,"webhook-cap.sqlite3"))
        key=Fernet.generate_key().decode()
        endpoint=r.create_webhook_endpoint(owner["organization_id"],"SOC","https://example.com/hooks",
                                           encrypt_secret("whsec_test_secret",key),["scan.completed"],owner["user_id"])
        delivery_id=r.emit_webhook_event(owner["organization_id"],"scan.completed",{"scan_id":"abc"})[0]

        class LargeResponse(FakeResponse):
            status_code=500
            def __init__(self): super().__init__(b"x"*100_000)

        def fake_post(url,data,timeout,allow_redirects,stream,headers):
            return LargeResponse()

        import app.worker as worker
        monkeypatch.setattr(worker.requests,"post",fake_post)

        class Config:
            APP_ENCRYPTION_KEY=key

        try:process_webhook(r,Config,{"delivery_id":delivery_id})
        except ValueError:pass
        stored=r.get_webhook_delivery(delivery_id)
        assert stored["status"]=="FAILED"
        assert stored["response_code"]==500
        assert len(stored["response_body"])<17_000
        assert "truncated at 16384 bytes" in stored["response_body"]


def test_webhook_retry_and_pause_lifecycle_is_safe(monkeypatch, webhook_dns):
    with tempfile.TemporaryDirectory() as d:
        r,owner,_=setup_repo(os.path.join(d,"webhook-lifecycle.sqlite3"))
        key=Fernet.generate_key().decode()
        endpoint=r.create_webhook_endpoint(owner["organization_id"],"SOC","https://example.com/hooks",
                                           encrypt_secret("whsec_test_secret",key),["scan.completed"],owner["user_id"])
        delivery_id=r.emit_webhook_event(owner["organization_id"],"scan.completed",{"scan_id":"one"})[0]

        def fake_post(url,data,timeout,allow_redirects,stream,headers):
            return FakeResponse()
        import app.worker as worker
        monkeypatch.setattr(worker.requests,"post",fake_post)

        class Config:
            APP_ENCRYPTION_KEY=key

        assert process_webhook(r,Config,{"delivery_id":delivery_id})=="DELIVERED"
        assert r.retry_webhook_delivery(delivery_id,owner["organization_id"]) is False

        paused_id=r.emit_webhook_event(owner["organization_id"],"scan.completed",{"scan_id":"two"})[0]
        r.update_webhook_endpoint(endpoint["id"],owner["organization_id"],{"active":False})
        assert process_webhook(r,Config,{"delivery_id":paused_id})=="CANCELLED"
        paused=r.get_webhook_delivery(paused_id)
        assert paused["status"]=="CANCELLED"
        assert r.retry_webhook_delivery(paused_id,owner["organization_id"]) is False

def test_webhook_delete_cancels_queued_jobs_and_blocks_running_delivery():
    with tempfile.TemporaryDirectory() as d:
        r,owner,_=setup_repo(os.path.join(d,"webhook-delete.sqlite3"))
        key=Fernet.generate_key().decode()
        endpoint=r.create_webhook_endpoint(owner["organization_id"],"SOC","https://example.com/hooks",
                                           encrypt_secret("whsec_test_secret",key),["scan.completed"],owner["user_id"])
        delivery_id=r.emit_webhook_event(owner["organization_id"],"scan.completed",{"scan_id":"one"})[0]
        assert r.delete_webhook_endpoint(endpoint["id"],owner["organization_id"])
        with r.conn() as db:
            assert db.execute("select count(*) from webhook_deliveries where id=?",(delivery_id,)).fetchone()[0]==0
            queued=[dict(x) for x in db.execute("select status,payload_json from jobs where kind='webhook'")]
            assert any(x["status"]=="CANCELLED" and delivery_id in x["payload_json"] for x in queued)

        endpoint2=r.create_webhook_endpoint(owner["organization_id"],"SOC 2","https://example.com/hooks2",
                                            encrypt_secret("whsec_test_secret",key),["scan.completed"],owner["user_id"])
        running_id=r.create_webhook_delivery(endpoint2["id"],"scan.completed",{"event":"scan.completed","data":{}})["id"]
        r.mark_webhook_delivery_running(running_id)
        try:
            r.delete_webhook_endpoint(endpoint2["id"],owner["organization_id"])
            assert False,"running delivery must block deletion"
        except ValueError as e:
            assert "in progress" in str(e)

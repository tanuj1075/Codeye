# REST API Documentation

Interactive OpenAPI / Swagger documentation is automatically served by FastAPI at `http://127.0.0.1:8000/docs`.

## Endpoint Summary

- **Health**: `GET /api/health`
- **Authentication**: `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/change-password`, `POST /api/auth/onboarding/complete`
- **Dashboard**: `GET /api/dashboard/summary`, `GET /api/dashboard/activity`
- **Applications**: `GET /api/applications`, `POST /api/applications`, `GET /api/applications/{id}`, `PUT /api/applications/{id}`, `DELETE /api/applications/{id}`, `POST /api/applications/{id}/versions`
- **Inspection & Analysis**: `POST /api/inspection/upload`, `GET /api/inspection/files`, `POST /api/inspection/local-snapshot`, `POST /api/analysis`, `GET /api/analysis`, `GET /api/analysis/{id}`, `GET /api/analysis/{id}/progress`, `POST /api/analysis/{id}/cancel`, `GET /api/analysis/{id}/bdf`, `GET /api/analysis/{id}/comparison`, `GET /api/analysis/{id}/report`, `GET /api/history`
- **Evidence & SIEM Events**: `GET /api/evidence`, `GET /api/evidence/{id}`, `POST /api/evidence/{id}/custody`, `POST /api/events/import`, `GET /api/events`, `GET /api/events/{id}`
- **Detection, IOC, YARA, Findings & Alerts**: `GET /api/rules`, `POST /api/rules`, `PUT /api/rules/{id}`, `POST /api/rules/{id}/test`, `POST /api/iocs`, `POST /api/iocs/match`, `POST /api/yara-rules`, `GET /api/findings`, `GET /api/alerts`, `PUT /api/alerts/{id}`
- **Incidents & Network**: `GET /api/incidents`, `POST /api/incidents`, `GET /api/incidents/{id}`, `PUT /api/incidents/{id}`, `POST /api/incidents/{id}/notes`, `GET /api/network-indicators`, `PUT /api/network-indicators/{id}`
- **Reports, Users, Audit & Settings**: `GET /api/reports`, `POST /api/reports`, `GET /api/reports/{id}/download?format=PDF|CSV|JSON`, `GET /api/users`, `POST /api/users`, `PUT /api/users/{id}`, `GET /api/audit-logs`, `GET /api/settings`, `PUT /api/settings`

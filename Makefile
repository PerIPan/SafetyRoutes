# SafetyRoutes — one-command operations. Run `make up` from a fresh clone.
.PHONY: up down seed scan-server logs help

help:
	@echo "make up          - clone + start Artemis, build + start the app and DB, wire them together"
	@echo "make seed        - load the sample report at /demo"
	@echo "make scan-server - run the bundled Trivy scan -> reports/ (upload in the wizard)"
	@echo "make logs        - tail the app logs"
	@echo "make down        - stop everything (add ARGS=-v to also wipe the database)"

up:
	./scripts/up.sh

down:
	./scripts/down.sh $(ARGS)

seed:
	docker compose exec app npm run db:seed

scan-server:
	./scripts/scan-server.sh

logs:
	docker compose logs -f app

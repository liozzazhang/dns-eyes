# dns-eyes — build, release & deploy
#
# Version SSOT: dns_eyes/__init__.py (__version__)
#
# Full pipeline (version -> tag -> build -> push -> Ansible -> health check,
# rolling the git tag back if anything fails):
#   make deploy
#
# Release without deploying:
#   make release
#
# Overrides:
#   make deploy DEPLOY_HOST=192.0.2.10 DEPLOY_USER=deploy SSH_KEY=~/.ssh/id_rsa
#   make deploy ALLOW_DIRTY=1      # tag despite uncommitted changes
#   make deploy SKIP_TAG=1         # redeploy without touching git tags

REGISTRY     ?= registry.example.com
IMAGE_NAME   ?= dns-eyes
VERSION      := $(shell python3 scripts/read_version.py)
IMAGE_TAG    ?= $(VERSION)
IMAGE        := $(REGISTRY)/$(IMAGE_NAME):$(IMAGE_TAG)

# The deploy target is x86_64; building on an arm64 workstation without this
# yields a container that dies in runc with "write init-p: broken pipe".
PLATFORM     ?= linux/amd64

DEPLOY_HOST  ?= 192.0.2.10
DEPLOY_USER  ?= deploy
SSH_KEY      ?= $(HOME)/.ssh/id_rsa

ANSIBLE_DIR  := deploy/ansible
INVENTORY    := $(ANSIBLE_DIR)/inventory/hosts.yml
SECRETS_DIR  := $(CURDIR)/deploy/secrets
DOCKER_CFG   := $(HOME)/.docker/config.json

RELEASE_ARGS := --registry $(REGISTRY) --image-name $(IMAGE_NAME) --platform $(PLATFORM)
ifdef ALLOW_DIRTY
RELEASE_ARGS += --allow-dirty
endif
ifdef SKIP_TAG
RELEASE_ARGS += --skip-tag
endif

DEPLOY_ARGS  := --deploy \
	--deploy-host $(DEPLOY_HOST) \
	--deploy-user $(DEPLOY_USER) \
	--ssh-key $(SSH_KEY) \
	--secrets-dir $(SECRETS_DIR) \
	--ansible-dir $(ANSIBLE_DIR)

.PHONY: help version build push release deploy deploy-only deploy-secrets deploy-check ping

help:
	@echo "Version (SSOT): $(VERSION)"
	@echo "Image:          $(IMAGE) ($(PLATFORM))"
	@echo ""
	@echo "Targets:"
	@echo "  make deploy          Full pipeline: tag v$(VERSION) -> build -> push -> Ansible -> health"
	@echo "  make release         Tag + build + push, no deploy"
	@echo "  make deploy-only     Ansible only, reusing the pushed image (no tagging)"
	@echo "  make deploy-secrets  Bootstrap deploy/secrets from local config (~/.docker, config/)"
	@echo "  make build           Build $(IMAGE)"
	@echo "  make push            Build and push $(IMAGE)"
	@echo "  make deploy-check    Ansible syntax check"
	@echo "  make ping            Test SSH to deploy host"

version:
	@echo $(VERSION)

build:
	docker build --platform $(PLATFORM) --build-arg APP_VERSION=$(VERSION) -t $(IMAGE) .

push: build
	docker push $(IMAGE)

release:
	python3 scripts/release.py $(RELEASE_ARGS)

deploy: deploy-secrets
	python3 scripts/release.py $(RELEASE_ARGS) $(DEPLOY_ARGS)

deploy-only: deploy-secrets
	python3 scripts/release.py $(RELEASE_ARGS) $(DEPLOY_ARGS) \
		--skip-tag --skip-build --skip-push

deploy-secrets:
	@python3 scripts/bootstrap_deploy_secrets.py
	@python3 scripts/sync_deploy_secret_files.py
	@if [ ! -f deploy/secrets/docker-config.json ]; then \
		if [ -f "$(DOCKER_CFG)" ]; then \
			cp "$(DOCKER_CFG)" deploy/secrets/docker-config.json; \
			chmod 600 deploy/secrets/docker-config.json; \
			echo "Copied $(DOCKER_CFG) -> deploy/secrets/docker-config.json"; \
		else \
			echo "Missing deploy/secrets/docker-config.json and $(DOCKER_CFG)"; exit 1; \
		fi; \
	fi

deploy-check:
	ANSIBLE_CONFIG=$(ANSIBLE_DIR)/ansible.cfg ansible-playbook --syntax-check -i $(INVENTORY) $(ANSIBLE_DIR)/playbook.yml

ping:
	ANSIBLE_CONFIG=$(ANSIBLE_DIR)/ansible.cfg ansible -i $(INVENTORY) dns_eyes -m ping \
		-e ansible_user=$(DEPLOY_USER) \
		-e ansible_ssh_private_key_file=$(SSH_KEY) \
		-e ansible_host=$(DEPLOY_HOST)

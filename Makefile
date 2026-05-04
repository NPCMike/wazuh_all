# /*******************************************************************************
#  * Copyright 2021 Intel
#  *
#  * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
#  * in compliance with the License. You may obtain a copy of the License at
#  *
#  * http://www.apache.org/licenses/LICENSE-2.0
#  *
#  * Unless required by applicable law or agreed to in writing, software distributed under the License
#  * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
#  * or implied. See the License for the specific language governing permissions and limitations under
#  * the License.
#  *
#  *******************************************************************************/

.PHONY: help pull run down clean get-token
.SILENT: help get-token

help:
	echo "See README.md or RESEARCH.md in this folder"

# This tool now only supports compose V2, aka "docker compose".
DOCKER_COMPOSE=docker compose

# Resolve user ID for rootless docker port mapping.
export USERID:=$(shell id -u)

# Set default rootful docker socket path otherwise detect rootless path.
export DOCKER_SOCKET_PATH=/var/run/docker.sock
ifneq (,$(wildcard /run/user/$(USERID)/docker.sock))
	export DOCKER_SOCKET_PATH := /run/user/$(USERID)/docker.sock
endif

pull:
	${DOCKER_COMPOSE} -f docker-compose.yml pull

run:
	${DOCKER_COMPOSE} -p edgex -f docker-compose.yml up -d

down:
	${DOCKER_COMPOSE} -p edgex -f docker-compose.yml down

clean:
	${DOCKER_COMPOSE} -p edgex -f docker-compose.yml down -v

get-token:
	DEV=$(DEV) \
	ARCH=$(ARCH) \
	cd ./compose-builder; sh get-api-gateway-token.sh

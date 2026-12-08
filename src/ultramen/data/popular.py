"""Curated lists of high-download packages used as typosquatting targets.

These lists deliberately include well-known *legitimate* near-neighbours
(e.g. ``preact`` next to ``react``) so they are never flagged against each other.
Contributions that extend these lists are very welcome.
"""

NPM_POPULAR: frozenset[str] = frozenset("""
react react-dom preact vue vuex nuxt next svelte angular @angular/core express koa fastify hapi
lodash lodash.merge underscore ramda axios node-fetch got request superagent cross-fetch
moment dayjs date-fns luxon chalk colors kleur picocolors commander yargs minimist meow inquirer
prompts ora debug winston pino morgan bunyan dotenv cross-env uuid nanoid shortid
webpack webpack-cli rollup vite esbuild parcel babel-core @babel/core @babel/preset-env
typescript ts-node tsx eslint prettier jest mocha chai sinon vitest cypress playwright puppeteer
jquery bootstrap tailwindcss postcss autoprefixer sass less styled-components emotion
redux react-redux mobx zustand rxjs immer classnames clsx prop-types
mongoose mongodb mysql mysql2 pg sequelize typeorm prisma knex redis ioredis sqlite3
socket.io ws body-parser cookie-parser cors helmet jsonwebtoken bcrypt bcryptjs passport
fs-extra glob rimraf mkdirp chokidar semver async bluebird q graceful-fs
js-yaml yaml xml2js cheerio jsdom marked markdown-it highlight.js
electron discord.js openai @anthropic-ai/sdk stripe aws-sdk firebase
nodemon pm2 concurrently npm-run-all husky lint-staged
coffee-script coffeescript crypto-js validator joi zod yup ajv
event-stream eslint-scope ua-parser-js coa rc colors faker node-ipc
""".split())

PYPI_POPULAR: frozenset[str] = frozenset("""
requests urllib3 httpx aiohttp httplib2 certifi idna charset-normalizer chardet
numpy scipy pandas polars matplotlib seaborn plotly bokeh scikit-learn sklearn
tensorflow keras torch torchvision jax transformers datasets tokenizers accelerate
openai anthropic langchain tiktoken
django flask fastapi starlette uvicorn gunicorn celery jinja2 werkzeug click typer rich
sqlalchemy psycopg2 psycopg2-binary pymysql pymongo redis boto3 botocore s3transfer awscli
pydantic attrs marshmallow dataclasses-json python-dateutil pytz tzdata arrow pendulum
pyyaml toml tomli setuptools wheel pip virtualenv poetry pipenv twine build
pytest pytest-cov coverage tox nox mock hypothesis black flake8 pylint mypy isort ruff
cryptography pyopenssl paramiko bcrypt pyjwt passlib oauthlib requests-oauthlib
beautifulsoup4 lxml html5lib selenium scrapy playwright
pillow opencv-python imageio
colorama termcolor tqdm six packaging pyparsing decorator wrapt
protobuf grpcio google-api-core google-auth googleapis-common-protos
docutils sphinx markdown pygments
python-dotenv dotenv jsonschema simplejson ujson orjson
selenium-wire discord.py python-telegram-bot tweepy
""".split())

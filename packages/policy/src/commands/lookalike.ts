/**
 * Look-alike package names (`supply-chain.lookalike`).
 *
 * A name is a look-alike when it is a known typosquat, or when it is not itself a popular package and differs from
 * one only by a typing slip an attacker registers: a separator dropped or added (`crossenv` for `cross-env`), two
 * neighbouring letters swapped (`lodahs`), a letter doubled (`expresss`) or one of a double dropped (`urlib3`), a
 * digit for a letter (`l0dash`), or a decoration added (`express.js`, `express-js`, `noderequest`; on PyPI
 * `python-`, `python3-`, `py`).
 *
 * The lists are short and curated: the most installed names per ecosystem and the published typosquat incidents. A
 * look-alike of a package outside the list is not recognised (docs/dev/command-classifier.md says so). The tier is
 * approve: a person sees the name before it installs.
 *
 * Pure, no imports.
 */

export type PackageEcosystem = 'npm' | 'pypi';

const NPM_POPULAR: readonly string[] = [
  'react', 'react-dom', 'react-router', 'react-router-dom', 'react-redux', 'redux', 'vue', 'vue-router', 'vuex', 'pinia', 'svelte', 'next', 'nuxt',
  'gatsby', 'astro', 'preact', 'solid-js', 'lit', 'alpinejs', 'express', 'koa', 'fastify', 'hapi', 'lodash', 'underscore', 'ramda', 'axios',
  'request', 'superagent', 'node-fetch', 'got', 'chalk', 'commander', 'yargs', 'minimist', 'debug', 'moment', 'dayjs', 'date-fns', 'luxon', 'uuid',
  'nanoid', 'dotenv', 'cross-env', 'cross-spawn', 'webpack', 'webpack-cli', 'webpack-dev-server', 'rollup', 'vite', 'esbuild', 'typescript',
  'eslint', 'prettier', 'jest', 'mocha', 'chai', 'sinon', 'vitest', 'cypress', 'playwright', 'puppeteer', 'jquery', 'bootstrap', 'tailwindcss',
  'postcss', 'autoprefixer', 'sass', 'node-sass', 'less', 'styled-components', 'mobx', 'rxjs', 'socket.io', 'socket.io-client', 'mongoose',
  'mongodb', 'mysql', 'mysql2', 'sequelize', 'prisma', 'knex', 'typeorm', 'drizzle-orm', 'redis', 'ioredis', 'body-parser', 'cors', 'helmet',
  'morgan', 'nodemon', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'passport', 'multer', 'nodemailer', 'cheerio', 'glob', 'rimraf', 'mkdirp',
  'fs-extra', 'semver', 'colors', 'classnames', 'prop-types', 'core-js', 'tslib', 'zod', 'joi', 'ajv', 'graphql', 'electron', 'discord.js',
  'three', 'chart.js', 'sharp', 'canvas', 'xml2js', 'js-yaml', 'yaml', 'yamljs', 'inquirer', 'execa', 'shelljs', 'async', 'bluebird',
  'immutable', 'form-data', 'http-proxy', 'http-server', 'concurrently', 'husky', 'lint-staged', 'ts-node', 'sqlite3', 'better-sqlite3',
  'mssql', 'grunt', 'grunt-cli', 'gulp', 'bower', 'babel-cli', 'babel-core', 'uglify-js', 'terser', 'browserify', 'karma', 'jasmine',
  'supertest', 'nock', 'chokidar', 'fabric', 'fluent-ffmpeg', 'node-gyp', 'clsx', 'formik', 'framer-motion', 'validator', 'dompurify',
  'marked', 'markdown-it', 'highlight.js', 'handlebars', 'jsdom', 'cookie-parser', 'express-session', 'compression', 'winston', 'pino',
  'aws-sdk', 'firebase', 'firebase-admin', 'stripe', 'twilio', 'openai', 'ethers', 'web3', 'crypto-js', 'node-forge', 'bignumber.js',
  'mqtt', 'amqplib', 'kafkajs', 'bullmq', 'node-cron', 'archiver', 'jszip', 'xlsx', 'papaparse', 'pdfkit', 'opencv4nodejs', 'puppeteer-core',
];

const PYPI_POPULAR: readonly string[] = [
  'requests', 'urllib3', 'numpy', 'pandas', 'scipy', 'matplotlib', 'seaborn', 'scikit-learn', 'tensorflow', 'torch', 'torchvision', 'keras',
  'flask', 'django', 'fastapi', 'uvicorn', 'gunicorn', 'celery', 'redis', 'sqlalchemy', 'psycopg2', 'psycopg2-binary', 'pymysql', 'pymongo',
  'boto3', 'botocore', 'awscli', 'pyyaml', 'jinja2', 'click', 'pytest', 'setuptools', 'wheel', 'python-dateutil', 'pytz', 'certifi', 'idna',
  'chardet', 'charset-normalizer', 'cryptography', 'pyjwt', 'paramiko', 'beautifulsoup4', 'lxml', 'pillow', 'opencv-python', 'selenium',
  'scrapy', 'tqdm', 'rich', 'typer', 'pydantic', 'httpx', 'aiohttp', 'attrs', 'colorama', 'termcolor', 'jellyfish', 'simplejson', 'ujson',
  'orjson', 'protobuf', 'grpcio', 'openai', 'anthropic', 'transformers', 'langchain', 'black', 'flake8', 'mypy', 'pylint', 'isort', 'ruff',
  'coverage', 'virtualenv', 'poetry', 'pipenv', 'docker', 'kubernetes', 'sentry-sdk', 'stripe', 'twilio', 'markdown', 'pygments', 'sphinx',
  'packaging', 'jsonschema', 'marshmallow', 'alembic', 'werkzeug', 'markupsafe', 'websockets', 'psutil', 'pyopenssl', 'bcrypt', 'passlib',
  'python-dotenv', 'dnspython', 'networkx', 'sympy', 'nltk', 'spacy', 'xgboost', 'lightgbm', 'plotly', 'streamlit', 'gradio', 'pyarrow',
  'polars', 'dask', 'jmespath', 'pyparsing', 'cffi', 'typing-extensions', 'faker', 'hypothesis', 'freezegun', 'requests-oauthlib',
];

/** Published typosquats (npm's 2017 `crossenv` set; PyPI's 2017 SK-CSIRT set, `colourama`, `jeIlyfish`, `python3-dateutil`). */
const KNOWN_TYPOSQUATS: Readonly<Record<PackageEcosystem, Readonly<Record<string, string>>>> = {
  npm: {
    crossenv: 'cross-env', 'cross-env.js': 'cross-env', babelcli: 'babel-cli', 'd3.js': 'd3', 'fabric-js': 'fabric', ffmepg: 'fluent-ffmpeg', gruntcli: 'grunt-cli',
    'http-proxy.js': 'http-proxy', 'jquery.js': 'jquery', mongose: 'mongoose', 'mssql-node': 'mssql', 'mssql.js': 'mssql', mysqljs: 'mysql', 'node-fabric': 'fabric',
    'node-opencv': 'opencv4nodejs', 'node-opensl': 'openssl', 'node-openssl': 'openssl', 'node-sqlite': 'sqlite3', 'node-tkinter': 'tkinter', nodecaffe: 'caffe',
    nodefabric: 'fabric', nodeffmpeg: 'fluent-ffmpeg', 'nodemailer-js': 'nodemailer', 'nodemailer.js': 'nodemailer', nodemssql: 'mssql', noderequest: 'request',
    nodesass: 'node-sass', nodesqlite: 'sqlite3', 'opencv.js': 'opencv4nodejs', 'openssl.js': 'openssl', 'proxy.js': 'http-proxy', shadowsock: 'shadowsocks',
    'sqlite.js': 'sqlite3', sqliter: 'sqlite3',
  },
  pypi: {
    acqusition: 'acquisition', 'apidev-coop': 'apidev-coop_cms', bzip: 'bz2file', crypt: 'the standard library crypt', 'django-server': 'django', pwd: 'the standard library pwd',
    'setup-tools': 'setuptools', telnet: 'the standard library telnetlib', urlib3: 'urllib3', urllib: 'the standard library urllib', colourama: 'colorama',
    jeilyfish: 'jellyfish', 'python3-dateutil': 'python-dateutil',
  },
};

const POPULAR: Readonly<Record<PackageEcosystem, ReadonlySet<string>>> = { npm: new Set(NPM_POPULAR), pypi: new Set(PYPI_POPULAR) };

/** PyPI's name normalisation (PEP 503): case and runs of `-`, `_`, `.` are one name. */
function pep503(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

const stripSeparators = (s: string): string => s.replace(/[-_.]/g, '');

function swappedNeighbours(a: string, b: string): boolean {
  if (a.length !== b.length || a.length < 5) return false;
  const diff: number[] = [];
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) diff.push(i);
  return diff.length === 2 && diff[1] === diff[0]! + 1 && a[diff[0]!] === b[diff[1]!] && a[diff[1]!] === b[diff[0]!];
}

/** `long` is `short` with one letter doubled (`expresss`). */
function doubledLetter(long: string, short: string): boolean {
  if (long.length !== short.length + 1 || short.length < 4) return false;
  for (let i = 1; i < long.length; i++) if (long[i] === long[i - 1] && /[a-z]/.test(long[i]!) && long.slice(0, i) + long.slice(i + 1) === short) return true;
  return false;
}

const DIGIT_FOR: Readonly<Record<string, string>> = { '0': 'o', '1': 'l', '3': 'e', '5': 's' };

function digitForLetter(cand: string, popular: string): boolean {
  if (cand.length !== popular.length || popular.length < 4) return false;
  let diffs = 0;
  for (let i = 0; i < cand.length; i++) {
    if (cand[i] === popular[i]) continue;
    const letter = DIGIT_FOR[cand[i]!];
    if (!(letter === popular[i] || (cand[i] === '1' && popular[i] === 'i'))) return false;
    diffs++;
  }
  return diffs === 1;
}

function decorated(cand: string, popular: string, eco: PackageEcosystem): boolean {
  if (popular.length < 4) return false;
  if (eco === 'npm') return cand === `${popular}.js` || cand === `${popular}-js` || cand === `node${popular}`;
  return cand === `python-${popular}` || cand === `python3-${popular}` || cand === `py${popular}` || cand === `${popular}-python`;
}

/**
 * The popular package `name` imitates, or `undefined`. A name that is itself on the popular list never is one; on
 * PyPI, a spelling of the same project (`Python_Dateutil`) is that project.
 */
export function lookalikeOf(name: string, eco: PackageEcosystem): string | undefined {
  const cand = eco === 'pypi' ? pep503(name) : name.toLowerCase();
  const known = KNOWN_TYPOSQUATS[eco][cand];
  if (known) return known;
  const popular = POPULAR[eco];
  if (popular.has(cand)) return undefined;
  for (const p of popular) {
    if (p.length < 4) continue;
    if (stripSeparators(cand) === stripSeparators(p) && cand !== p) return p;
    if (swappedNeighbours(cand, p) || doubledLetter(cand, p) || (p.length >= 5 && doubledLetter(p, cand)) || digitForLetter(cand, p) || decorated(cand, p, eco)) return p;
  }
  return undefined;
}

/** For tests: the popular lists. */
export const LOOKALIKE_POPULAR: Readonly<Record<PackageEcosystem, readonly string[]>> = { npm: NPM_POPULAR, pypi: PYPI_POPULAR };

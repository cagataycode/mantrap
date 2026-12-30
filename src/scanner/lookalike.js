// Spots package names that are one slip away from a popular package.

const POPULAR = 'react react-dom next vue svelte angular express koa fastify lodash underscore axios request chalk commander yargs debug semver typescript webpack rollup vite esbuild babel eslint prettier jest mocha chai sinon cypress playwright puppeteer moment dayjs date-fns uuid nanoid zod joi mongoose mongodb redis ioredis mysql mysql2 sequelize prisma knex sqlite3 dotenv cors helmet body-parser cookie-parser jsonwebtoken bcrypt bcryptjs passport socket.io graphql apollo-server tailwindcss postcss autoprefixer sass styled-components redux react-redux react-router react-router-dom zustand classnames clsx framer-motion three discord.js ethers web3 openai langchain colors rimraf glob minimist async bluebird rxjs immer inquirer ora execa cross-env cross-spawn nodemon concurrently husky lint-staged ts-node tsx pm2 winston pino morgan multer sharp cheerio jsdom marked handlebars ejs pug nodemailer stripe firebase electron form-data node-fetch crypto-js event-stream ws tslib'.split(' ');
const POPULAR_PYTHON = 'requests urllib3 numpy pandas scipy matplotlib scikit-learn tensorflow torch keras django flask fastapi uvicorn sqlalchemy pydantic pytest setuptools cryptography certifi charset-normalizer beautifulsoup4 lxml selenium scrapy pillow opencv-python colorama termcolor tqdm click jinja2 markupsafe pyyaml boto3 botocore awscli psycopg2 psycopg2-binary pymongo redis celery aiohttp websockets websocket-client httpx paramiko openai anthropic langchain transformers huggingface-hub tokenizers discord.py python-dateutil python-dotenv pycryptodome cryptocompare ccxt web3 python-binance yfinance virtualenv poetry pipenv black flake8 mypy pylint isort coverage sphinx jupyter notebook ipython simplejson attrs packaging docutils pygments rich typer loguru openpyxl xlsxwriter pyinstaller pyautogui pynput requests-oauthlib oauthlib google-auth protobuf grpcio kubernetes docker ansible alembic gunicorn marshmallow'.split(' ');

function oneEdit(a, b) { // one insert, delete, replace or swap
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  if (a.length === b.length) {
    return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
  }
  return a.length > b.length ? a.slice(i + 1) === b.slice(i) : a.slice(i) === b.slice(i + 1);
}

function twin(name, popular) {
  if (popular.includes(name)) return null;
  const plain = (s) => s.replace(/[-_.]/g, '');
  return popular.find((p) => p.length >= 5 && (oneEdit(name, p) || plain(name) === plain(p))) ?? null;
}

export const lookalike = (name) => (name.startsWith('@') ? null : twin(name, POPULAR));
export const lookalikePython = (name) => twin(name.toLowerCase(), POPULAR_PYTHON);

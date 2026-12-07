from . import bundler, coursier, npm, nuget, pipenv, pnpm, poetry, python, uv

ADAPTERS = (python, npm, pipenv, bundler, poetry, uv, pnpm, nuget, coursier)

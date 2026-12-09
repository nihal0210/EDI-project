import { createInMemoryRepositories } from '../src/db/index.js';
import { defineRepositoryContractTests } from './repositories.shared.js';

defineRepositoryContractTests('InMemoryRepositoryRegistry', () =>
  Promise.resolve({
    repos: createInMemoryRepositories(),
    cleanup: () => Promise.resolve(),
  }),
);

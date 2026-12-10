import { describe, it, expect } from 'vitest';
import { validateSkillAssetPath, computeSkillVersionHash, SkillValidationError } from '../src/index.js';

describe('Skills archive & path security', () => {
  it('blocks path traversal, absolute paths, and executable scripts', () => {
    expect(() => validateSkillAssetPath('../etc/passwd')).toThrow(SkillValidationError);
    expect(() => validateSkillAssetPath('/etc/passwd')).toThrow(SkillValidationError);
    expect(() => validateSkillAssetPath('scripts/run.sh')).toThrow(SkillValidationError);
    expect(() => validateSkillAssetPath('references/exploit.py')).toThrow(SkillValidationError);
    expect(() => validateSkillAssetPath('references/style-guide.md')).not.toThrow();
  });

  it('produces deterministic version hashes', () => {
    const h1 = computeSkillVersionHash('clean-code', '# Skill', [
      { path: 'references/b.md', content: 'b' },
      { path: 'references/a.md', content: 'a' },
    ]);
    const h2 = computeSkillVersionHash('clean-code', '# Skill', [
      { path: 'references/a.md', content: 'a' },
      { path: 'references/b.md', content: 'b' },
    ]);
    expect(h1).toBe(h2);
  });
});

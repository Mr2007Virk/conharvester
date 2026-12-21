import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["**/dist/**", "**/node_modules/**", "packages/core/src/__tests__/**", "apps/**"] },
  ...tseslint.configs.recommended,
  {
    files: ["packages/core/src/**/*.ts"],
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { "argsIgnorePattern": "^_" }],
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["node:*", "crypto", "fs", "path", "os", "stream", "buffer", "http", "https", "net", "tls"],
              message: "/packages/core must remain 100% browser- and Forge-safe with zero Node built-in imports."
            }
          ]
        }
      ],
      "no-restricted-globals": [
        "error",
        {
          name: "Buffer",
          message: "Use Uint8Array and TextEncoder instead of Node Buffer inside /packages/core."
        }
      ]
    }
  }
);

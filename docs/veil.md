# Use Break my app with Veil in OpenCode

1. Install [OpenCode](https://opencode.ai).
2. Create a key in [Veil](https://veil.brumeresearch.com) under API keys. An API credits key uses your credits. A plan key uses your Pro or Max limits.
3. In the terminal you'll run OpenCode from, set the key:

   ```bash
   export VEIL_KEY="paste-your-key-here"
   ```

4. Save this as `opencode.json` in your project. It doesn't contain your key.

   ```json
   {
     "$schema": "https://opencode.ai/config.json",
     "model": "veil/glm-5-3-flash-uncensored",
     "small_model": "veil/glm-5-3-flash-uncensored",
     "permission": { "bash": "ask", "edit": "ask" },
     "provider": {
       "veil": {
         "npm": "@ai-sdk/openai-compatible",
         "name": "Veil",
         "options": {
           "baseURL": "https://api.brumeresearch.com/v1",
           "apiKey": "{env:VEIL_KEY}"
         },
         "models": {
           "glm-5-3-flash-uncensored": {
             "name": "GLM 5.3 Flash Uncensored",
             "tool_call": true,
             "limit": { "context": 1000000, "output": 8192 }
           }
         }
       }
     }
   }
   ```

5. Run `opencode` in your project and ask it to use break-my-app.

For a bigger app, you can use a bigger model such as `glm-5-3-uncensored` or `kimi-k3-1-pro-uncensored`. They cost more. Replace the model name everywhere it appears in the file.

OpenCode will ask before it runs a command or changes a file. An uncensored model won't stop itself, so read what it asks to do before you approve it.

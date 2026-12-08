module.exports = {
  apps: [
    {
      name: 'omni-agent',
      script: './omni-agent-v6.js',
      args: '--headless',
      cwd: '/home/mass/pentest/omni',
      exec_mode: 'fork',
      instances: 1,
      max_memory_restart: '8G',
      node_args: '--max-old-space-size=8192 --max-http-header-size=16384',
      env: {
        NODE_ENV: 'production',
        OPENROUTER_API_KEY: process.env.OPENROUTER_API_KEY,
        MAX_CONCURRENT: '20',
        HEADLESS: 'true'
      },
      error_file: './logs/pm2-error.log',
      out_file: './logs/pm2-out.log',
      merge_logs: true,
      log_date_format: 'YYYY-MM-DD HH:mm:ss Z',
      autorestart: true,
      watch: false,
      max_restarts: 10,
      restart_delay: 5000,
      kill_timeout: 10000
    },
    {
      name: 'omni-gui',
      script: './omni-gui.js',
      cwd: '/home/mass/pentest/omni',
      exec_mode: 'fork',
      instances: 1,
      max_memory_restart: '4G',
      node_args: '--max-old-space-size=4096',
      env: {
        NODE_ENV: 'production',
        PORT: '3000'
      },
      error_file: './logs/gui-error.log',
      out_file: './logs/gui-out.log',
      merge_logs: true,
      log_date_format: 'YYYY-MM-DD HH:mm:ss Z',
      autorestart: true,
      watch: false,
      max_restarts: 10,
      restart_delay: 5000
    },
    {
      name: 'telegram-bot',
      script: './telegram-bot.js',
      cwd: '/home/mass/pentest/omni',
      exec_mode: 'fork',
      instances: 1,
      max_memory_restart: '2G',
      node_args: '--max-old-space-size=2048',
      env: {
        NODE_ENV: 'production'
      },
      error_file: './logs/tg-error.log',
      out_file: './logs/tg-out.log',
      merge_logs: true,
      log_date_format: 'YYYY-MM-DD HH:mm:ss Z',
      autorestart: true,
      watch: false,
      max_restarts: 10,
      restart_delay: 5000
    }
  ]
};
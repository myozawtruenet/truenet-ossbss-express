module.exports = {
  apps: [{
    name: "truenet-ossbss",
    script: "server.js",
    cwd: "/var/www/truenet-ossbss",
    env: { NODE_ENV: "production" }
  }]
};

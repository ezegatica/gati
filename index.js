const { createHash } = require('node:crypto');

const email = "egatica@kovix-group.com";

const barebonesEmail = email.trim().toLocaleLowerCase();

const hashedEmail = createHash('md5').update(barebonesEmail).digest('hex');



// Convert to gravatar url

const url = "https://www.gravatar.com/avatar/" + hashedEmail;

console.log(url)
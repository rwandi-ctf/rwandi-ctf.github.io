const { htmlTag } = require('hexo-util');

const people = {
    tomato: {
        image: "https://cdn.discordapp.com/avatars/234312273605296129/51ebdaadb65f279337ce85dd19df6c54.png",
    },
    foo: {
        image: "https://cdn.discordapp.com/avatars/345425473213562900/1ec645eb0a860dc440750c3ac0e960d8.png",
    },
    hartmannsyg: {
        image: "https://cdn.discordapp.com/avatars/1154815737341419530/642de2cc83c049d7aa44a1ebb4b43331.png",
    },
    fs: {
        image: "https://cdn.discordapp.com/avatars/933347118402392085/c0af9cb752f6db7984931306a5a2d204.png",
    },
    treeindustry: {
        image: "https://cdn.discordapp.com/avatars/637581035227447296/84fe734b031efc508797991d7642d295.png",
    },
    squiddy: {
        image: "https://cdn.discordapp.com/avatars/412969691276115968/1f31f1a29a6334d32dea12924d059416.png",
    },
    rottenlemons : {
        image: "https://cdn.discordapp.com/avatars/763769697396326432/f107d886d3ca7a1f2a53ff43046180c4.png"
    }
}

hexo.extend.tag.register('person', function (args, content) {
    const name = args[0]
    const person = people[name]
    if (!person) return htmlTag("div", {}, `unknown person ${name}`, false);
    const img = htmlTag("img", { class: "inline-image rounded-full", width: 30, height: 30, src: person.image }, ' ')
    const link = htmlTag("a", { href: `/tags/author-${name}/` }, name, false)
    return htmlTag("span", {}, img + link, false);
})

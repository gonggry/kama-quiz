# 卡马杯答题助手 · Kama Quiz

输入记得的几个字，按专题缩小范围，再对照题干、选项和答案。**12 个专题，10,375 道题**，题库与检索程序一起提供。

本题库由作者参考官方示例题库，结合收集的练习资料整理、去重并校对而成。

[下载源码 ZIP](https://github.com/gonggry/kama-quiz/archive/refs/heads/main.zip)　·　[快速开始](#start)　·　[反馈问题](https://github.com/gonggry/kama-quiz/issues)　·　[作者的其他作品](https://gonggry.github.io/#work)

![示例检索结果和专题筛选](docs/preview.jpg)

<a id="start"></a>

## 在本机运行

安装 [Node.js](https://nodejs.org/) 24 或更新版本。下载 ZIP 并解压，在能看到 `package.json` 的文件夹里打开终端，依次运行下面的命令。

```sh
npm start
```

首次启动时，终端会显示用户名 `admin` 和随机生成的本机密码。保存好密码，再打开 [127.0.0.1:3030](http://127.0.0.1:3030/) 登录。以后启动沿用原账号，密码只在首次初始化时显示。

试着搜索“实践”，选择一个专题，看看相近题目有哪些不同。即使题干相似，也要核对选项的内容和顺序。搜索记录按本机账号独立保存。

## 获取题库

[浏览题库目录](questions/)　·　[字段与来源说明](questions/README.md)

| 单选 | 多选 | 保留其他答案版本 | 标记待核 |
| --- | --- | --- | --- |
| 6,770 | 3,605 | 64 | 16 |

后两列是题目标记，数量已包含在总数中。题库分成 21 个 JSON 文件，无需解压或手工合并即可使用。可用 `node export.cjs` 导出一份 `exports/bank.jsonl`。

文字检索在本机运行。拍照识别、联网搜索和模型解释需要另行配置服务。请勿将账号、搜索日志、个人照片或密钥上传到仓库。

## 参与开发

运行 `npm test` 检查本地修改，提交前请阅读[贡献指南](CONTRIBUTING.md)。原创代码采用 [MIT 许可](LICENSE)。题库单独提供，见[数据说明](questions/README.md)。

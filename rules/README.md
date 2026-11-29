# geosite:google

google.txt 是 v2fly/domain-list-community 的官方导出器对 google 分类的完整导出，源提交为 a8727b99c31d7868243010ebdafb65fbfb6d19d6，SHA256 为 054b4848e199df71b69e8c2aede8fc2aac392dcc28f338ded0b1857136026a5d。该数据随二进制嵌入；运行时无需 DNS 或网络来加载规则。上游 MIT 许可证随附于 LICENSE。

在该提交的上游仓库根目录执行以下命令可重新生成。导出器处理 include、归属及属性；使用未限定属性的完整分类。

~~~sh
mkdir -p ../export
go run . -exportlists google -outputdir ../export
sha256sum ../export/google.txt
~~~

更新时先检查上游来源、类型及分类变化，随后替换本文件夹的快照和版本说明，执行 go test 及构建。当前包含 840 条 domain、125 条 full、2 条 regexp，无 keyword；未知的新语法会导致该分类配置验证失败。域名匹配遵循完整标签边界，保留 TLD、正则和带 @cn/@ads 等属性的条目。上游分类也覆盖其所列的 Android、Firebase、Blogspot、Go 等生态服务；需要差异时配置具体主机例外。

[上游来源](https://github.com/v2fly/domain-list-community/tree/a8727b99c31d7868243010ebdafb65fbfb6d19d6)

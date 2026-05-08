#include <linux/init.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/proc_fs.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/ip.h>
#include <linux/icmp.h>
#include <linux/if_ether.h>
#include <linux/netdevice.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <net/checksum.h>
#include <net/ip.h>
#include <net/route.h>

MODULE_LICENSE("GPL");

static __be32 users_ip = 0;

__be32 get_ip_from_string(const char *input, const char *delimiter, bool* error) 
{
    char *writable_copy = kstrdup(input, GFP_KERNEL);
    if (writable_copy == NULL) return NULL;

    char *token;
    int shift = 0;
    __be32 res_ip = 0;
    while ((token = strsep(&writable_copy, delimiter)) != NULL) {
        if (shift >= 4) {
            *error = true;
            return res_ip;
        }
        if (strlen(token) == 0) {
            *error = true;
            return res_ip;
        }

        __u32 ip_byte;
        kstrtou32(token, 10, &ip_byte);
        res_ip = res_ip | (ip_byte << (shift * 8));
        ++shift;
    }
    error = shift != 4;

    kfree(writable_copy);

    return res_ip;
}

static struct proc_dir_entry* proc_entry;

static ssize_t custom_write(struct file *file, const char __user *user_buf, size_t count, loff_t *ppos)
{
    char kernel_buffer[256];
    if (count > sizeof(kernel_buffer)) {
        return -EINVAL;
    }
    if (copy_from_user(kernel_buffer, user_buf, count)) {
        return -EFAULT;
    }
    kernel_buffer[count] = '\0';

    bool error = false;
    __be32 ip = get_ip_from_string(kernel_buffer, ".", &error);
    if(error) {
        printk("IP is invalid\n");
        return -EINVAL;
    }
    users_ip = ip;
    printk("IP is set to: %pI4\n", &users_ip);
    return count;
}

static const struct proc_ops pops = 
{
    .proc_write = custom_write
};

static struct nf_hook_ops nfin;

static bool send_echo_reply_if_request(struct sk_buff *skb, const struct nf_hook_state *state)
{
    struct iphdr *iph = ip_hdr(skb);
    unsigned int ip_header_len = ip_hdrlen(skb);

    struct icmphdr *icmph = (struct icmphdr *)((unsigned char *)iph + ip_header_len);

    if (iph->protocol != IPPROTO_ICMP || icmph->type != ICMP_ECHO) {
        return false;
    }

    struct sk_buff *reply_skb = skb_copy_expand(skb, LL_MAX_HEADER, skb_tailroom(skb), GFP_ATOMIC);
    if (!reply_skb) {
        return false;
    }

    skb_reset_network_header(reply_skb);
    struct iphdr *reply_iph = ip_hdr(reply_skb);
    ip_header_len = ip_hdrlen(reply_skb);
    struct icmphdr *reply_icmph = (struct icmphdr *)((unsigned char *)reply_iph + ip_header_len);
    __be32 reply_dst = reply_iph->saddr;

    struct flowi4 fl4;
    memset(&fl4, 0, sizeof(fl4));
    fl4.daddr = reply_dst;
    fl4.flowi4_proto = IPPROTO_ICMP;

    struct rtable *rt = ip_route_output_key(state->net, &fl4);
    if (IS_ERR(rt)) {
        printk("Unexpected error\n");
        kfree_skb(reply_skb);
        return false;
    }

    unsigned int icmp_len = ntohs(reply_iph->tot_len) - ip_header_len;
    reply_icmph->type = ICMP_ECHOREPLY;
    reply_icmph->checksum = 0;
    reply_icmph->checksum = ip_compute_csum(reply_icmph, icmp_len);

    swap(reply_iph->saddr, reply_iph->daddr);
    reply_iph->check = 0;
    ip_send_check(reply_iph);

    skb_set_transport_header(reply_skb, ip_header_len);
    reply_skb->protocol = htons(ETH_P_IP);
    reply_skb->dev = NULL;
    skb_dst_drop(reply_skb);
    skb_dst_set(reply_skb, &rt->dst);

    ip_local_out(state->net, NULL, reply_skb);
    return true;
}

static unsigned int hook_func_in(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
    if(!skb) {
        return NF_ACCEPT;
    }

    struct iphdr *iph = ip_hdr(skb);
    if(users_ip == iph->daddr) {
        if (send_echo_reply_if_request(skb, state)) {
            return NF_DROP;
        }
    }

    return NF_ACCEPT;
}

static int __init custom_init(void) 
{
    printk("Ping module is mounted\n");

    proc_entry = proc_create("ping_module", 0666, NULL, &pops);

    nfin.hook     = hook_func_in;
    nfin.hooknum  = NF_INET_LOCAL_OUT;
    nfin.pf       = PF_INET;
    nfin.priority = NF_IP_PRI_FIRST;
    nf_register_net_hook(&init_net, &nfin);

    return 0;
}

static void __exit custom_exit(void) 
{
    printk("Ping module is unmounted\n");

    nf_unregister_net_hook(&init_net, &nfin);
    proc_remove(proc_entry);
}

module_init(custom_init);
module_exit(custom_exit);
